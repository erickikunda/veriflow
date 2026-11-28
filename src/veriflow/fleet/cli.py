"""The veriflow fleet command group; local commands and their defaults are unchanged."""

from pathlib import Path
from typing import Annotated

import typer

fleet_app = typer.Typer(no_args_is_help=True, help="Fleet mode: shared PostgreSQL state")
ConfigOption = Annotated[Path, typer.Option("--config", help="Fleet configuration JSON")]


@fleet_app.command("migrate")
def migrate_command(
    config: ConfigOption,
    grant_runtime: Annotated[
        str | None, typer.Option(help="Runtime role that gets data access only, never DDL")
    ] = None,
):
    """Upgrade the fleet schema with the migration role; runtime replicas never migrate."""
    from veriflow.cli import perform
    from veriflow.domain import VeriFlowError
    from veriflow.fleet import config as fleet_config
    from veriflow.fleet import persistence

    def operation():
        loaded = fleet_config.load(config)
        if loaded.migration_database_url_env is None:
            raise VeriFlowError("Configuration has no migration_database_url_env")
        bind = persistence.engine(
            persistence.database_url(loaded.migration_database_url_env), loaded.database
        )
        try:
            revision = persistence.migrate(bind)
            if grant_runtime is not None:
                persistence.grant_runtime(bind, grant_runtime)
        finally:
            bind.dispose()
        return {"schema_revision": revision, "runtime_role_granted": grant_runtime}

    perform(operation)


@fleet_app.command("db-status")
def db_status_command(config: ConfigOption):
    """Check with the runtime role that the fleet schema is exactly at this release's head."""
    from veriflow.cli import perform
    from veriflow.fleet import config as fleet_config
    from veriflow.fleet import persistence

    def operation():
        loaded = fleet_config.load(config)
        bind = persistence.engine(
            persistence.database_url(loaded.database_url_env), loaded.database
        )
        try:
            return {"schema_revision": persistence.check_schema(bind), "status": "current"}
        finally:
            bind.dispose()

    perform(operation)


def runtime_store(loaded):
    from veriflow.fleet import artifacts, persistence

    bind = persistence.engine(persistence.database_url(loaded.database_url_env), loaded.database)
    return bind, artifacts.open_store(loaded.artifact_backend)


@fleet_app.command("artifacts-orphans")
def artifacts_orphans_command(
    config: ConfigOption,
    limit: Annotated[int, typer.Option(help="Objects to classify in this page")] = 1000,
    after: Annotated[str | None, typer.Option(help="next_after from the previous page")] = None,
    apply: Annotated[
        bool, typer.Option(help="Delete orphans; needs orphan_cleanup set to delete")
    ] = False,
):
    """Report unreferenced objects of finished attempts; a dry run unless --apply."""
    from veriflow.cli import perform
    from veriflow.fleet import config as fleet_config
    from veriflow.fleet import publication

    def operation():
        loaded = fleet_config.load(config)
        bind, store = runtime_store(loaded)
        try:
            return publication.orphan_report(
                bind, store, loaded.artifact_backend, limit=limit, after=after, apply=apply
            )
        finally:
            bind.dispose()

    perform(operation)


@fleet_app.command("artifacts-check")
def artifacts_check_command(
    config: ConfigOption,
    limit: Annotated[int, typer.Option(help="Accepted artifacts to check in this page")] = 1000,
    after: Annotated[str | None, typer.Option(help="next_after from the previous page")] = None,
):
    """Find accepted artifacts whose pinned object is missing or replaced; repairs nothing."""
    from veriflow.cli import perform
    from veriflow.fleet import config as fleet_config
    from veriflow.fleet import publication

    def operation():
        loaded = fleet_config.load(config)
        bind, store = runtime_store(loaded)
        try:
            return publication.accepted_report(bind, store, limit=limit, after=after)
        finally:
            bind.dispose()

    perform(operation)
