from alembic import context

from veriflow.fleet.persistence import SCHEMA, VERSION_TABLE

connection = context.config.attributes["connection"]
context.configure(
    connection=connection,
    version_table=VERSION_TABLE,
    version_table_schema=SCHEMA,
    include_schemas=True,
    # Fleet history only: local SQLite migrations and other schemas are never touched.
    include_name=lambda name, kind, _: kind != "schema" or name == SCHEMA,
    target_metadata=context.config.attributes.get("target_metadata"),
)
with context.begin_transaction():
    context.run_migrations()
