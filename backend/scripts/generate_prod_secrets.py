"""Production Secrets Generator for Docker Compose & Secret Managers.

Generates high-entropy cryptographic keys and files in ./secrets/
with proper file permissions (chmod 600 where supported).
Never check the generated ./secrets/*.txt files into version control!
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

# Add backend to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import generate_totp_secret, password_hash


def generate_production_secrets(output_dir: Path, operator_password: str | None = None) -> None:
    output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    if output_dir.is_symlink() or (
        hasattr(os, "getuid") and output_dir.stat().st_uid != os.getuid()
    ):
        raise ValueError("Credential directory must be owned by the provisioning user")
    password = operator_password or secrets.token_urlsafe(24)
    db_password = secrets.token_urlsafe(32)
    app_password = secrets.token_urlsafe(32)
    values = {
        "secret_key": secrets.token_urlsafe(48),
        "webhook_signing_secret": secrets.token_urlsafe(48),
        "unsubscribe_signing_key": secrets.token_urlsafe(48),
        "postgres_password": db_password,
        "database_url": f"postgresql+psycopg://bms_runtime:{app_password}@pgbouncer:6432/bms",
        "userlist": f'"bms_runtime" "{app_password}"',
        "operator_totp_secret": generate_totp_secret(),
        "operator_password_hash": password_hash.hash(password),
    }
    if not operator_password:
        values["operator_initial_password"] = password
    if any((output_dir / (name + ".txt")).exists() for name in values):
        raise FileExistsError(
            "Existing credentials found. Use an empty directory for initial provisioning."
        )
    # Individual files are bind-mounted for different, unprivileged container UIDs.
    # The enclosing directory is accessible only to its owner on the host.
    output_dir.chmod(0o700)
    created = []
    try:
        for name, value in values.items():
            target = output_dir / (name + ".txt")
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(target)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(value + "\n")
            if name != "operator_initial_password":
                target.chmod(0o444)
    except Exception:
        for target in created:
            target.unlink()
        raise
    print(
        f"Provisioned credentials in {output_dir.resolve()}. Enroll the operator using the protected files."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate production secrets for Docker secrets")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "secrets",
        help="Directory where secret files will be written (default: ./secrets)",
    )
    parser.add_argument(
        "--password",
        type=str,
        default=None,
        help="Custom plain operator password to hash (if omitted, a secure random one is generated)",
    )
    args = parser.parse_args()
    generate_production_secrets(args.output_dir, operator_password=args.password)


if __name__ == "__main__":
    main()
