"""Database backup and restore verification script.

Supports local SQLite backups via atomic SQLite backup API, and PostgreSQL via pg_dump/pg_restore.
Performs an isolated verification restore drill to validate integrity and table row counts.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path


def backup_sqlite(source_path: Path, dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if not source_path.is_file():
        raise FileNotFoundError("SQLite source database does not exist")
    fd, filename = tempfile.mkstemp(prefix="bms-sqlite-", suffix=".db", dir=dest_dir)
    os.close(fd)
    backup_file = Path(filename)

    # Use SQLite online backup API for safe, atomic backup even while DB is open
    src_conn = sqlite3.connect(source_path.resolve().as_uri() + "?mode=ro", uri=True)
    dst_conn = sqlite3.connect(str(backup_file))
    with dst_conn:
        src_conn.backup(dst_conn)
    dst_conn.close()
    src_conn.close()

    return backup_file


def verify_restore_sqlite(backup_file: Path) -> dict:
    if not backup_file.exists():
        raise FileNotFoundError(f"Backup file not found: {backup_file}")

    conn = sqlite3.connect(str(backup_file))
    cursor = conn.cursor()

    # 1. Quick integrity check
    cursor.execute("PRAGMA integrity_check;")
    integrity = cursor.fetchone()[0]

    # 2. Check tables present
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = [r[0] for r in cursor.fetchall()]

    counts = {}
    for table in [
        "contacts",
        "consent_records",
        "suppressions",
        "campaigns",
        "email_templates",
        "outbox_messages",
        "audit_events",
    ]:
        if table in tables:
            cursor.execute(f"SELECT COUNT(*) FROM {table};")
            counts[table] = cursor.fetchone()[0]

    # 3. Check migration revision
    version_num = None
    if "alembic_version" in tables:
        cursor.execute("SELECT version_num FROM alembic_version;")
        row = cursor.fetchone()
        version_num = row[0] if row else None

    conn.close()

    return {
        "status": "verified"
        if integrity == "ok" and version_num and len(counts) == 7
        else "failed",
        "integrity": integrity,
        "backup_file": str(backup_file),
        "backup_size_bytes": backup_file.stat().st_size,
        "alembic_version": version_num,
        "table_counts": counts,
        "verified_at": datetime.now(UTC).isoformat(),
    }


def postgres_drill(source: str, target: str, directory: Path) -> dict:
    """Dump a consistent snapshot, restore to a fresh database and compare counts."""
    import psycopg
    from psycopg import sql
    from sqlalchemy.engine import make_url

    src = make_url(source).set(drivername="postgresql")
    dst = make_url(target).set(drivername="postgresql")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    name = "bms_restore_" + uuid.uuid4().hex
    fd, filename = tempfile.mkstemp(dir=directory, prefix="bms-pg-", suffix=".dump")
    tables = [
        "contacts",
        "consent_records",
        "suppressions",
        "campaigns",
        "campaign_recipients",
        "email_templates",
        "outbox_messages",
        "dispatch_attempts",
        "campaign_events",
        "audit_events",
    ]

    def manifest(conn):
        counts = {
            table: conn.execute(
                sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))
            ).fetchone()[0]
            for table in tables
        }
        revision = conn.execute("SELECT version_num FROM alembic_version").fetchone()[0]
        return counts, revision

    def cli(command, url, *args, **kwargs):
        # libpq accepts the password through its environment, keeping it out of argv.
        from sqlalchemy.engine import URL

        uri = URL.create(
            url.drivername,
            username=url.username,
            host=url.host,
            port=url.port,
            database=url.database,
            query=url.query,
        )
        subprocess.run(
            [command, "--dbname", uri.render_as_string(hide_password=False), *args],
            env={**os.environ, "PGPASSWORD": url.password or os.environ.get("PGPASSWORD", "")},
            check=True,
            **kwargs,
        )

    with (
        os.fdopen(fd, "wb") as dump,
        psycopg.connect(src.render_as_string(hide_password=False)) as conn,
    ):
        conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        snapshot = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]
        expected = manifest(conn)
        cli("pg_dump", src, "--format=custom", "--snapshot", snapshot, stdout=dump)
    with psycopg.connect(dst.render_as_string(hide_password=False), autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            restored = dst.set(database=name)
            cli(
                "pg_restore", restored, "--exit-on-error", "--no-owner", "--no-privileges", filename
            )
            with psycopg.connect(restored.render_as_string(hide_password=False)) as conn:
                actual = manifest(conn)
            if expected != actual:
                raise RuntimeError(
                    "Restored table counts or migration revision differ from the snapshot"
                )
        finally:
            admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
    return {
        "status": "verified",
        "backup_file": filename,
        "alembic_version": actual[1],
        "table_counts": actual[0],
    }


def main():
    parser = argparse.ArgumentParser(description="BMS Backup & Isolated Restore Drill")
    parser.add_argument(
        "--db-path", default="backend/bms-check.sqlite3", help="Source SQLite DB path"
    )
    parser.add_argument("--backup-dir", default="backups", help="Destination backup directory")
    parser.add_argument("--verify-only", help="Verify an existing backup file")
    parser.add_argument(
        "--postgres",
        action="store_true",
        help="Use BACKUP_DATABASE_URL and RESTORE_ADMIN_URL (direct PostgreSQL connections)",
    )
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parents[2]
    backup_dir = project_root / args.backup_dir

    if args.postgres:
        report = postgres_drill(
            os.environ["BACKUP_DATABASE_URL"], os.environ["RESTORE_ADMIN_URL"], backup_dir
        )
        print(json.dumps(report, indent=2))
        return
    if args.verify_only:
        target = Path(args.verify_only)
        if not target.is_absolute():
            target = project_root / target
        report = verify_restore_sqlite(target)
        print(json.dumps(report, indent=2))
        sys.exit(0 if report["status"] == "verified" else 1)

    src_db = Path(args.db_path)
    if not src_db.is_absolute():
        src_db = project_root / src_db

    if not src_db.is_file():
        parser.error("Supply an existing BMS database with --db-path or select --postgres")
    backup_file = backup_sqlite(src_db, backup_dir)
    report = verify_restore_sqlite(backup_file)
    print("=== BACKUP & RESTORE DRILL REPORT ===")
    print(json.dumps(report, indent=2))
    sys.exit(0 if report["status"] == "verified" else 1)


if __name__ == "__main__":
    main()
