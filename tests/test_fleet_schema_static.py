import json
from importlib.resources import files
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import BigInteger, DateTime
from sqlalchemy import exc as sqlalchemy_exc

from veriflow.domain import VeriFlowError
from veriflow.fleet import persistence
from veriflow.fleet.config import FleetConfig

EXAMPLE = Path(__file__).parents[1] / "examples" / "fleet-config.json"
# Tables that are not tenant data, or whose tenant is optional by design.
TENANT_EXEMPT = {"tenants", "configuration_audits", "dispatch_controls"}


def scripts():
    config = Config()
    config.set_main_option("script_location", str(files("veriflow.fleet") / "migrations"))
    return ScriptDirectory.from_config(config)


def test_history_is_linear_and_head_matches_the_release():
    directory = scripts()
    assert directory.get_heads() == [persistence.HEAD]
    chain = [script.revision for script in directory.walk_revisions()]
    assert chain == ["f0005", "f0004", "f0003", "f0002", "f0001"]
    assert directory.get_revision("f0001").down_revision is None


def test_every_tenant_table_carries_tenant_id_and_zoned_times():
    for table in persistence.metadata.tables.values():
        assert table.schema == persistence.SCHEMA
        if table.name not in TENANT_EXEMPT:
            assert not table.c.tenant_id.nullable, table.name
        for column in table.c:
            if isinstance(column.type, DateTime):
                assert column.type.timezone, f"{table.name}.{column.name}"
            if column.name.endswith("micro_usd"):
                assert isinstance(column.type, BigInteger), f"{table.name}.{column.name}"


def test_session_table_stores_only_digests():
    sessions = persistence.metadata.tables["fleet.browser_sessions"]
    assert {c.name for c in sessions.primary_key} == {"session_digest"}
    assert not {"session_id", "token", "cookie"} & set(sessions.c.keys())


def test_database_url_is_read_from_the_environment_without_echo(monkeypatch):
    monkeypatch.delenv("FLEET_URL_TEST", raising=False)
    with pytest.raises(VeriFlowError, match="Set FLEET_URL_TEST"):
        persistence.database_url("FLEET_URL_TEST")
    monkeypatch.setenv("FLEET_URL_TEST", "mysql://user:hunter2@db/fleet")
    with pytest.raises(VeriFlowError) as caught:
        persistence.database_url("FLEET_URL_TEST")
    assert "hunter2" not in str(caught.value)
    monkeypatch.setenv("FLEET_URL_TEST", "postgresql://user:pw@db/fleet")
    assert persistence.database_url("FLEET_URL_TEST").startswith("postgresql+psycopg://")


def test_migration_role_needs_its_own_url():
    document = json.loads(EXAMPLE.read_text())
    document["migration_database_url_env"] = document["database_url_env"]
    with pytest.raises(ValueError, match="own database URL"):
        FleetConfig.model_validate_json(json.dumps(document))


def test_database_settings_are_bounded():
    document = json.loads(EXAMPLE.read_text())
    for field, value in (("pool_size", 500), ("statement_timeout_ms", 0)):
        document["database"] = {field: value}
        with pytest.raises(ValueError):
            FleetConfig.model_validate_json(json.dumps(document))


def test_unreachable_database_error_hides_the_url():
    settings = FleetConfig.model_validate_json(EXAMPLE.read_text()).database
    bind = persistence.engine(
        "postgresql+psycopg://someone:hunter2@127.0.0.1:1/fleet",
        settings.model_copy(update={"connect_timeout_seconds": 1}),
    )
    with pytest.raises(VeriFlowError) as caught:
        persistence.check_schema(bind)
    assert "hunter2" not in str(caught.value) and "127.0.0.1" not in str(caught.value)
    bind.dispose()


@pytest.mark.parametrize(
    "error",
    [
        sqlalchemy_exc.TimeoutError("QueuePool limit of size 1 overflow 0 reached, user:hunter2"),
        sqlalchemy_exc.NoSuchModuleError("Can't load plugin: hunter2"),
        sqlalchemy_exc.ArgumentError("Could not parse URL from string 'hunter2'"),
    ],
)
def test_errors_without_a_dbapi_cause_stay_controlled(error):
    assert getattr(error, "orig", None) is None

    def fail():
        raise error

    with pytest.raises(VeriFlowError) as caught:
        persistence.safe(fail, "Fleet database is unavailable")
    assert str(caught.value) == f"Fleet database is unavailable ({type(error).__name__})"
    assert "hunter2" not in str(caught.value)
