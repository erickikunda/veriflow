import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from veriflow.fleet.config import DatabaseSettings

ADMIN_ENV = "VERIFLOW_FLEET_TEST_DATABASE_URL"
REQUIRE_ENV = "VERIFLOW_FLEET_REQUIRE_POSTGRES"


def unavailable(reason):
    # CI sets the require flag: a missing service is a failure there, never a silent skip.
    if os.environ.get(REQUIRE_ENV) == "1":
        pytest.fail(f"PostgreSQL is required: {reason}")
    pytest.skip(f"PostgreSQL tests need {ADMIN_ENV}: {reason}")


@pytest.fixture(scope="session")
def postgres_admin():
    url = os.environ.get(ADMIN_ENV)
    if not url:
        unavailable("variable is not set")
    try:
        import psycopg  # noqa: F401
    except ImportError:
        unavailable("install the fleet extra")
    admin = create_engine(
        make_url(url).set(drivername="postgresql+psycopg"), isolation_level="AUTOCOMMIT"
    )
    try:
        with admin.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:
        unavailable(f"cannot connect ({type(exc).__name__})")
    yield admin
    admin.dispose()


@pytest.fixture
def fleet_db(postgres_admin):
    """A new database owned by its own migration role, plus a runtime role with CONNECT only."""
    name = f"fleet_{uuid4().hex[:12]}"
    migrator, runtime = f"{name}_migrator", f"{name}_app"
    with postgres_admin.connect() as connection:
        connection.execute(text(f"CREATE ROLE {migrator} LOGIN"))
        connection.execute(text(f"CREATE ROLE {runtime} LOGIN"))
        connection.execute(text(f"CREATE DATABASE {name} OWNER {migrator}"))
        connection.execute(text(f"REVOKE ALL ON DATABASE {name} FROM PUBLIC"))
        connection.execute(text(f"GRANT CONNECT ON DATABASE {name} TO {runtime}"))
    base = postgres_admin.url
    engines = []

    def url(role):
        return base.set(username=role, password=None, database=name)

    def engine(role, settings=None):
        from veriflow.fleet import persistence

        created = persistence.engine(url(role), settings or DatabaseSettings())
        engines.append(created)
        return created

    yield SimpleNamespace(
        name=name,
        migrator=migrator,
        runtime=runtime,
        url=url,
        engine=engine,
    )
    for created in engines:
        created.dispose()
    with postgres_admin.connect() as connection:
        connection.execute(text(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
        connection.execute(text(f"DROP ROLE IF EXISTS {runtime}"))
        connection.execute(text(f"DROP ROLE IF EXISTS {migrator}"))
