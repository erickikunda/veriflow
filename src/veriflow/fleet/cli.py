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


@fleet_app.command("worker")
def worker_command(
    config: ConfigOption,
    owner: Annotated[str, typer.Option(help="Worker identity recorded on each attempt")],
    workspace: Annotated[Path, typer.Option(help="Private scratch root for attempts")],
    joern_home: Annotated[
        Path | None, typer.Option(help="Joern CLI directory (local backend)")
    ] = None,
    backend: Annotated[str, typer.Option(help="local (development) or container")] = "local",
    image: Annotated[str | None, typer.Option(help="Pinned runner image (container)")] = None,
    resource_class: Annotated[
        list[str] | None, typer.Option(help="Resource class to claim; repeatable")
    ] = None,
    retained_root: Annotated[
        Path | None, typer.Option(help="Directory of retained development archives")
    ] = None,
    retained_integration: Annotated[
        list[str] | None, typer.Option(help="Integration ID served from the retained root")
    ] = None,
    max_jobs: Annotated[int | None, typer.Option(help="Stop after this many attempts")] = None,
    idle_seconds: Annotated[float, typer.Option(help="Wait when no work is eligible")] = 5.0,
):
    """Claim and run attempts until stopped; SIGTERM or SIGINT drains, then exits."""
    import signal

    from veriflow.cli import perform
    from veriflow.domain import VeriFlowError
    from veriflow.fleet import artifacts, backends, persistence
    from veriflow.fleet import config as fleet_config
    from veriflow.fleet.queue import QueueService
    from veriflow.fleet.worker import Worker, WorkerSettings

    def operation():
        loaded = fleet_config.load(config)
        classes = tuple(resource_class or [item.id for item in loaded.catalog.resource_classes])
        if backend == "local":
            if loaded.deployment_profile != "development":
                raise VeriFlowError("The local backend is development-only; use container")
            if joern_home is None:
                raise VeriFlowError("The local backend needs --joern-home")
            runner = backends.LocalBackend(joern_home)
        elif backend == "container":
            if image is None or len(classes) != 1:
                raise VeriFlowError("The container backend needs --image and one resource class")
            runner = backends.ContainerBackend(image, loaded.catalog.resource_class(classes[0]))
        else:
            raise VeriFlowError("Backend must be local or container")
        bind = persistence.engine(
            persistence.database_url(loaded.database_url_env), loaded.database
        )
        persistence.check_schema(bind)
        queue = QueueService(bind, loaded.queue, artifact_root=loaded.artifact_backend.prefix)
        worker = Worker(
            queue,
            artifacts.open_store(loaded.artifact_backend),
            runner,
            loaded,
            WorkerSettings(
                owner=owner,
                workspace_root=workspace.absolute(),
                resource_classes=classes,
                retained_root=None if retained_root is None else retained_root.absolute(),
                retained_integrations=tuple(retained_integration or ()),
                idle_seconds=idle_seconds,
            ),
        )
        for sent in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sent, lambda *_: worker.drain())
        try:
            outcomes = worker.run(max_jobs=max_jobs)
        finally:
            bind.dispose()
        return {"owner": owner, "attempts": len(outcomes), "outcomes": outcomes}

    perform(operation)
