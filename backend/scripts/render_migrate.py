"""Apply database migrations on Render (pre-deploy command).

Render runs this before each deploy of the web service and the worker. Both may
start at the same time, so an advisory lock serializes them: the second caller
waits, then finds the schema already at head and does nothing.

Uses the managed database's owner credentials from DATABASE_URL. The settings
module normalizes Render's postgresql:// URL to the psycopg 3 driver.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

MIGRATION_LOCK_ID = 63819142
CONNECT_ATTEMPTS = 30


def main() -> None:
    import psycopg
    from alembic import command
    from alembic.config import Config
    from sqlalchemy.engine import make_url

    from app.settings import settings

    url = make_url(settings.database_url).set(drivername="postgresql")
    dsn = url.render_as_string(hide_password=False)

    for attempt in range(1, CONNECT_ATTEMPTS + 1):
        try:
            lock_conn = psycopg.connect(dsn, autocommit=True, connect_timeout=10)
            break
        except psycopg.OperationalError as exc:
            if attempt == CONNECT_ATTEMPTS:
                raise
            print(f"Database not reachable yet ({exc.__class__.__name__}); retrying", flush=True)
            time.sleep(5)

    with lock_conn:
        print("Waiting for migration lock", flush=True)
        lock_conn.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_ID,))
        try:
            command.upgrade(Config(str(BACKEND / "alembic.ini")), "head")
            print("Database schema is at head", flush=True)
        finally:
            lock_conn.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK_ID,))


if __name__ == "__main__":
    main()
