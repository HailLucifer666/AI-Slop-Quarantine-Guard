"""Alembic environment — offline and online, one config source.

The URL comes from the same `app.config.settings.database_url` the app uses, so a
migration can never be pointed at a different database than the running process.
`alembic.ini`'s placeholder URL is deliberately NOT read: a migration applied to the
wrong database is unrecoverable.
"""
import asyncio
from logging.config import fileConfig

from alembic import context

from app.config import settings
from app.db.models import Base
from app.db.session import engine

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

# Alembic compares against this; sync (psycopg/aiosqlite) URL forms are derived from
# the async one the app uses.
def _sync_url() -> str:
    return settings.database_url.replace("+aiosqlite", "").replace("+asyncpg", "+psycopg2")


def run_migrations_offline() -> None:
    context.configure(
        url=_sync_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    async with engine.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await engine.dispose()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
