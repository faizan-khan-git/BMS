from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, inspect, pool, text

from app import models  # noqa: F401
from app.db import Base
from app.settings import settings

config = context.config
config.set_main_option("sqlalchemy.url", settings.database_url.replace("%", "%%"))
if config.config_file_name:
    fileConfig(config.config_file_name)
target_metadata = Base.metadata


def run_migrations_offline() -> None:
    context.configure(
        url=settings.database_url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connect_args = (
        {"prepare_threshold": None}
        if settings.database_url.startswith("postgresql")
        else {}
    )
    connectable = engine_from_config(
        config.get_section(config.config_ini_section) or {},
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )
    with connectable.connect() as connection:
        with connection.begin():
            if inspect(connection).has_table("alembic_version"):
                # Both revisions changed identifiers only, with identical DDL.
                for old, new in (("0008_normalize_campaign_recipients", "0008_recipients"),
                                 ("0009_outbox_bounce_complaint_status", "0009_outbox_status")):
                    connection.execute(text("UPDATE alembic_version SET version_num=:new WHERE version_num=:old"),
                                       {"old": old, "new": new})
        context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
