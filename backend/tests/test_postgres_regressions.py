"""PostgreSQL-backed regression tests for production-only failure modes.

SQLite does not enforce foreign keys or PostgreSQL enums, which is why the
following defects escaped the default suite. Run with:

    TEST_POSTGRES_URL=postgresql+psycopg://bms:...@host:5432/bms_test pytest tests/test_postgres_regressions.py

The suite is skipped automatically when TEST_POSTGRES_URL is not set.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker

from app.main import approve_campaign, delete_template, verify_and_process_webhook
from app.models import (
    Campaign,
    CampaignEvent,
    ConsentRecord,
    Contact,
    EmailTemplate,
    OutboxMessage,
    OutboxStatus,
    Suppression,
    SuppressionReason,
    normalize_email,
)
from app.settings import settings
from app.suppression import upsert_global_suppression
from app.webhooks.sns_router import process_sns_notification
from app.worker import _claim_rows, enqueue_campaign

PG_URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not PG_URL, reason="TEST_POSTGRES_URL is not configured")


@pytest.fixture(scope="module")
def pg_engine():
    admin = create_engine(PG_URL, isolation_level="AUTOCOMMIT")
    name = "bms_test_" + uuid.uuid4().hex
    url = admin.url.set(database=name)
    with admin.connect() as conn:
        conn.execute(text(f'CREATE DATABASE "{name}"'))
    engine = create_engine(url, connect_args={"prepare_threshold": None})
    try:
        subprocess.run(
            [sys.executable, "-m", "alembic", "upgrade", "head"],
            check=True,
            cwd=Path(__file__).resolve().parents[1],
            env={
                **os.environ,
                "DATABASE_URL": url.render_as_string(hide_password=False),
                "DATABASE_URL_FILE": "",
            },
        )
        yield engine
    finally:
        engine.dispose()
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
        admin.dispose()


@pytest.fixture
def pg_session(pg_engine):
    session = sessionmaker(bind=pg_engine, expire_on_commit=False)()
    yield session
    session.close()


def _template(db, name="PG Template") -> EmailTemplate:
    template = EmailTemplate(
        name=name,
        subject="Postgres subject",
        sender_name="PG Sender",
        sender_email="sender@example.com",
        mailing_address="123 Example Street",
        html_body="<p>Body {{unsubscribe_url}}</p>",
        text_body="Body {{unsubscribe_url}}",
    )
    db.add(template)
    db.commit()
    return template


def _contact_with_consent(db, email: str, purpose: str = "pg_purpose") -> Contact:
    contact = Contact(email=email, email_normalized=normalize_email(email))
    db.add(contact)
    db.flush()
    db.add(
        ConsentRecord(
            contact_id=contact.id,
            source="pg_test",
            consented_at=datetime.now(UTC),
            purpose=purpose,
            provenance="pytest",
        )
    )
    db.commit()
    return contact


def test_campaign_events_allow_null_campaign_on_postgres(pg_session):
    pg_session.add(
        CampaignEvent(
            event_key="pg:untagged:1",
            campaign_id=None,
            event_type="delivered",
            detail="untagged SES event",
        )
    )
    pg_session.commit()
    row = pg_session.scalar(select(CampaignEvent).where(CampaignEvent.event_key == "pg:untagged:1"))
    assert row is not None and row.campaign_id is None


def test_provider_webhook_without_campaign_id_is_accepted(pg_session):
    body = json.dumps(
        {
            "event_id": "pg-webhook-untagged-1",
            "event_type": "delivered",
            "email": "untagged@example.com",
        }
    ).encode()
    signature = hmac.new(settings.webhook_signing_secret.encode(), body, hashlib.sha256).hexdigest()

    result = verify_and_process_webhook(body, signature, "127.0.0.1", pg_session)
    assert result["status"] == "processed"

    event = pg_session.scalar(
        select(CampaignEvent).where(CampaignEvent.event_key == "webhook:pg-webhook-untagged-1")
    )
    assert event is not None and event.campaign_id is None


def test_sns_bounce_without_tags_is_accepted(pg_session, monkeypatch):
    monkeypatch.setattr(settings, "sns_verify_signature", False)
    payload = {
        "Type": "Notification",
        "MessageId": "pg-sns-untagged-1",
        "TopicArn": "arn:aws:sns:us-east-1:123456789012:bms",
        "Timestamp": "2026-01-01T00:00:00.000Z",
        "SigningCertURL": "https://sns.us-east-1.amazonaws.com/SimpleNotificationService-pg.pem",
        "Signature": "not-checked",
        "SignatureVersion": "2",
        "Message": json.dumps(
            {
                "eventType": "Bounce",
                "mail": {"destination": ["bounced@example.com"], "tags": {}},
                "bounce": {
                    "bounceType": "Permanent",
                    "bouncedRecipients": [
                        {"emailAddress": "bounced@example.com", "diagnosticCode": "5.1.1"}
                    ],
                },
            }
        ),
    }
    result = process_sns_notification(json.dumps(payload).encode(), pg_session)
    assert result["status"] == "processed"

    event = pg_session.scalar(
        select(CampaignEvent).where(
            CampaignEvent.event_key
            == "sns:bounce:" + hashlib.sha256(b"pg-sns-untagged-1:bounced@example.com").hexdigest()
        )
    )
    assert event is not None and event.campaign_id is None
    suppression = pg_session.scalar(
        select(Suppression).where(Suppression.email_normalized == "bounced@example.com")
    )
    assert suppression is not None and suppression.reason == SuppressionReason.HARD_BOUNCE


def test_bulk_enqueue_on_postgres_writes_pending_enum(pg_session):
    purpose = "pg_enqueue"
    _contact_with_consent(pg_session, "enqueue1@example.com", purpose)
    _contact_with_consent(pg_session, "enqueue2@example.com", purpose)
    template = _template(pg_session)
    campaign = Campaign(name="PG Enqueue", template_id=template.id, consent_purpose=purpose)
    pg_session.add(campaign)
    pg_session.commit()

    approve_campaign(campaign.id, pg_session)
    added = enqueue_campaign(campaign.id, pg_session)
    pg_session.commit()

    assert added == 2
    statuses = pg_session.scalars(
        select(OutboxMessage.status).where(OutboxMessage.campaign_id == campaign.id)
    ).all()
    assert statuses == [OutboxStatus.PENDING, OutboxStatus.PENDING]


def test_claim_rows_is_exclusive(pg_session):
    template = _template(pg_session)
    campaign = Campaign(name="PG Claim", template_id=template.id, consent_purpose="pg")
    pg_session.add(campaign)
    pg_session.commit()
    message = OutboxMessage(
        campaign_id=campaign.id,
        email_normalized="claim@example.com",
        idempotency_key="pg-claim-key-1",
        status=OutboxStatus.PENDING,
    )
    pg_session.add(message)
    pg_session.commit()

    first = _claim_rows(pg_session, [message.id])
    second = _claim_rows(pg_session, [message.id])
    assert len(first) == 1 and second == []


def test_template_delete_returns_conflict(pg_session):
    template = _template(pg_session, "Referenced Template")
    campaign = Campaign(name="Refs Template", template_id=template.id, consent_purpose="pg")
    pg_session.add(campaign)
    pg_session.commit()

    with pytest.raises(HTTPException) as exc_info:
        delete_template(template.id, pg_session)
    assert exc_info.value.status_code == 409


def test_suppression_downgrade_prevented_on_postgres(pg_session):
    email = "pg-severity@example.com"
    upsert_global_suppression(pg_session, email, SuppressionReason.COMPLAINT, source="aws_sns")
    pg_session.commit()
    upsert_global_suppression(pg_session, email, SuppressionReason.UNSUBSCRIBE, source="link")
    pg_session.commit()

    row = pg_session.scalar(
        select(Suppression).where(Suppression.email_normalized == normalize_email(email))
    )
    assert row is not None and row.reason == SuppressionReason.COMPLAINT


def test_campaign_event_campaign_id_is_nullable_in_schema(pg_engine):
    from sqlalchemy import inspect

    columns = {col["name"]: col for col in inspect(pg_engine).get_columns("campaign_events")}
    assert columns["campaign_id"]["nullable"] is True
