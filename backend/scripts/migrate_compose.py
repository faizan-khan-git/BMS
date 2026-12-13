"""Migrate the bundled PostgreSQL service and grant the runtime role application access."""

import os
from pathlib import Path

import psycopg
from alembic import command
from alembic.config import Config
from psycopg import sql
from sqlalchemy.engine import URL, make_url


def main():
    runtime = make_url(Path(os.environ.pop("DATABASE_URL_FILE")).read_text().strip())
    if runtime.username != "bms_runtime" or runtime.database != "bms" or not runtime.password:
        raise ValueError("Provision a bms_runtime database URL for the web and worker services")
    password = Path("/run/secrets/postgres_password").read_text().strip()
    admin = URL.create(
        "postgresql+psycopg",
        username="bms",
        password=password,
        host="postgres",
        port=5432,
        database="bms",
    )
    os.environ["DATABASE_URL"] = admin.render_as_string(hide_password=False)
    command.upgrade(Config("alembic.ini"), "head")
    with psycopg.connect(
        admin.set(drivername="postgresql").render_as_string(hide_password=False)
    ) as db:
        db.execute("SELECT pg_advisory_xact_lock(63819142)")
        exists = db.execute(
            "SELECT rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls "
            "FROM pg_roles WHERE rolname='bms_runtime'"
        ).fetchone()
        if exists and exists[0]:
            raise RuntimeError("The existing runtime role has administrative privileges")
        action = sql.SQL("ALTER ROLE") if exists else sql.SQL("CREATE ROLE")
        db.execute(
            sql.SQL("{} bms_runtime LOGIN PASSWORD {}").format(
                action, sql.Literal(runtime.password)
            )
        )
        db.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        db.execute("GRANT CONNECT ON DATABASE bms TO bms_runtime")
        db.execute("GRANT USAGE ON SCHEMA public TO bms_runtime")
        db.execute("GRANT SELECT ON alembic_version TO bms_runtime")
        db.execute(
            "GRANT SELECT, INSERT, UPDATE ON contacts, consent_records, suppressions, "
            "import_batches, operator_sessions, audit_events, email_templates, campaigns, "
            "outbox_messages, campaign_events, campaign_recipients, dispatch_attempts, worker_heartbeat TO bms_runtime"
        )
        db.execute(
            "GRANT DELETE ON contacts, consent_records, import_batches, operator_sessions, email_templates TO bms_runtime"
        )
        db.execute("GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO bms_runtime")


if __name__ == "__main__":
    main()
