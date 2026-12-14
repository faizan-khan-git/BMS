from pathlib import Path
from typing import Any

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    debug: bool = True
    secret_key: str = "local-only-change-me"
    secret_key_file: str | None = None
    unsubscribe_signing_key: str = "local-only-unsubscribe-key-change-me"
    unsubscribe_signing_key_file: str | None = None
    webhook_signing_secret: str = "local-only-webhook-secret-change-me"
    webhook_signing_secret_file: str | None = None
    operator_username: str = "operator"
    operator_password_hash: str = ""
    operator_password_hash_file: str | None = None
    operator_totp_secret: str = ""
    operator_totp_secret_file: str | None = None
    session_max_age_seconds: int = 28800
    secure_cookies: bool = False
    database_url: str = "postgresql+psycopg://bms:bms_local_only@localhost:5432/bms"
    database_url_file: str | None = None
    redis_url: str = "redis://localhost:6379/0"
    email_provider: str = "mock"
    mail_from_name: str = "Bulk Mail Manager Local"
    mail_from_address: str = "operator@example.test"
    unsubscribe_mailto: str = ""
    reply_to_address: str | None = None
    custom_mail_from_domain: str | None = None
    mail_from_domain: str = "bounces.example.test"
    public_base_url: str = ""

    # AWS SES & SNS Configuration
    aws_region: str = "us-east-1"
    aws_access_key_id: str | None = None
    aws_secret_access_key: str | None = None
    aws_session_token: str | None = None
    ses_configuration_set: str | None = None
    ses_ip_pool: str | None = None
    sns_verify_signature: bool = True
    sns_topic_arn: str = ""
    max_sends_per_day: int = 200
    max_sends_per_second: int = 1
    feedback_timeout_seconds: int = 900
    operator_test_address: str = ""

    # Database Pool Sizing
    db_pool_size: int = 10
    db_max_overflow: int = 15
    db_pool_recycle: int = 1800
    db_pool_timeout: int = 30

    # ISP Rate Throttling
    isp_rate_google: float = 20.0
    isp_burst_google: int = 40
    isp_rate_yahoo: float = 10.0
    isp_burst_yahoo: int = 20
    isp_rate_microsoft: float = 10.0
    isp_burst_microsoft: int = 20
    isp_rate_apple: float = 5.0
    isp_burst_apple: int = 10
    isp_rate_default: float = 10.0
    isp_burst_default: int = 20

    max_sends_per_minute: int = 10
    max_campaign_recipients: int = 50000
    dispatch_stale_seconds: int = 300
    contacts_page_size: int = 100

    @model_validator(mode="before")
    @classmethod
    def load_file_based_secrets(cls, data: Any) -> Any:
        if isinstance(data, dict):
            mapping = {
                "secret_key": "secret_key_file",
                "unsubscribe_signing_key": "unsubscribe_signing_key_file",
                "webhook_signing_secret": "webhook_signing_secret_file",
                "operator_password_hash": "operator_password_hash_file",
                "operator_totp_secret": "operator_totp_secret_file",
                "database_url": "database_url_file",
            }
            for target_field, file_field in mapping.items():
                file_path = data.get(file_field)
                if file_path:
                    p = Path(file_path)
                    if not p.is_file():
                        raise ValueError(f"Configured secret file for {target_field} is missing")
                    data[target_field] = p.read_text(encoding="utf-8").strip()
            # Managed providers (e.g. Render) hand out postgres:// or postgresql:// URLs.
            # Pin the psycopg 3 driver that the application and migrations require.
            url = data.get("database_url")
            if isinstance(url, str):
                for prefix in ("postgres://", "postgresql://"):
                    if url.startswith(prefix):
                        data["database_url"] = "postgresql+psycopg://" + url[len(prefix) :]
                        break
        return data

    @model_validator(mode="after")
    def validate_runtime_configuration(self):
        if self.app_env not in {"development", "test", "staging", "production"}:
            raise ValueError("APP_ENV must be development, test, staging, or production")
        if self.email_provider not in {"mock", "ses"}:
            raise ValueError(f"EMAIL_PROVIDER must be 'mock' or 'ses', got '{self.email_provider}'")
        if self.session_max_age_seconds < 300 or self.session_max_age_seconds > 86400:
            raise ValueError("SESSION_MAX_AGE_SECONDS must be between 300 and 86400")
        if self.max_sends_per_minute < 1 or self.max_campaign_recipients < 1:
            raise ValueError("Sending caps must be positive")
        if self.unsubscribe_mailto:
            from email_validator import validate_email

            self.unsubscribe_mailto = validate_email(
                self.unsubscribe_mailto, check_deliverability=False
            ).normalized
        if self.public_base_url and not self.public_base_url.startswith(("http://", "https://")):
            raise ValueError("PUBLIC_BASE_URL must include the http:// or https:// scheme")
        if (
            min(self.max_sends_per_day, self.max_sends_per_second, self.feedback_timeout_seconds)
            < 1
        ):
            raise ValueError("Sending limits and feedback timeout must be positive")
        if self.email_provider == "ses" and self.app_env != "production":
            raise ValueError("Live SES requires APP_ENV=production")
        if self.app_env == "production":
            if not self.sns_verify_signature:
                raise ValueError("Production requires SNS signature verification")
            if not self.redis_url or not self.database_url.startswith("postgresql+psycopg://"):
                raise ValueError("Production requires PostgreSQL and Redis")
            if self.debug:
                raise ValueError("DEBUG must be false in production")
            if (
                len(self.secret_key) < 32
                or self.secret_key.startswith("replace-with-")
                or self.secret_key == "local-only-change-me"
            ):
                raise ValueError(
                    "Production SECRET_KEY must be a unique value of at least 32 characters"
                )
            if not self.operator_password_hash:
                raise ValueError("OPERATOR_PASSWORD_HASH must be configured in production")
            if not self.operator_totp_secret:
                raise ValueError("OPERATOR_TOTP_SECRET must be configured in production")
            if not self.secure_cookies:
                raise ValueError("SECURE_COOKIES must be true in production")
            from urllib.parse import urlsplit

            origin = urlsplit(self.public_base_url)
            if (
                origin.scheme != "https"
                or not origin.hostname
                or origin.username
                or origin.password
                or origin.path not in {"", "/"}
                or origin.query
                or origin.fragment
            ):
                raise ValueError("PUBLIC_BASE_URL must use https in production")
            if (
                len(self.unsubscribe_signing_key) < 32
                or self.unsubscribe_signing_key.startswith("replace-with-")
                or self.unsubscribe_signing_key == "local-only-unsubscribe-key-change-me"
            ):
                raise ValueError(
                    "UNSUBSCRIBE_SIGNING_KEY must be unique, stable, and at least 32 characters"
                )
            if (
                len(self.webhook_signing_secret) < 32
                or self.webhook_signing_secret.startswith("replace-with-")
                or self.webhook_signing_secret == "local-only-webhook-secret-change-me"
            ):
                raise ValueError(
                    "WEBHOOK_SIGNING_SECRET must be unique, stable, and at least 32 characters"
                )
            if self.email_provider == "ses":
                import re

                if not re.fullmatch(
                    r"arn:aws(?:-cn|-us-gov)?:sns:"
                    + re.escape(self.aws_region)
                    + r":\d{12}:[\w-]+",
                    self.sns_topic_arn,
                ):
                    raise ValueError("Set SNS_TOPIC_ARN to the trusted topic in AWS_REGION")
                if not self.ses_configuration_set:
                    raise ValueError(
                        "SES_CONFIGURATION_SET is required for SES in production so provider events are published"
                    )
                if self.mail_from_address.endswith(
                    "example.test"
                ) or self.mail_from_domain.endswith("example.test"):
                    raise ValueError(
                        "MAIL_FROM_ADDRESS and MAIL_FROM_DOMAIN must be verified domains in production"
                    )
                if self.custom_mail_from_domain and self.custom_mail_from_domain.endswith(
                    "example.test"
                ):
                    raise ValueError(
                        "CUSTOM_MAIL_FROM_DOMAIN must be a verified bounce subdomain in production"
                    )
        if self.operator_totp_secret:
            import base64

            clean = self.operator_totp_secret.strip().replace(" ", "").upper()
            missing = len(clean) % 8
            if missing:
                clean += "=" * (8 - missing)
            try:
                decoded = base64.b32decode(clean, casefold=True)
                if len(decoded) < 10:
                    raise ValueError("OPERATOR_TOTP_SECRET too short")
            except Exception as exc:
                raise ValueError("OPERATOR_TOTP_SECRET must be a valid Base32 secret") from exc
        return self

    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[2] / ".env",
        secrets_dir="/run/secrets" if Path("/run/secrets").is_dir() else None,
        extra="ignore",
        hide_input_in_errors=True,
    )


settings = Settings()
