"""Focused regression tests for the production-hardening changes.

These run against the default SQLite test fixture and cover behaviour that does
not depend on PostgreSQL-specific types.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.main import list_contacts
from app.models import (
    Campaign,
    CampaignEvent,
    Contact,
    Suppression,
    SuppressionReason,
    normalize_email,
)
from app.suppression import upsert_global_suppression
from app.templates import TemplateInput, build_rfc_compliant_mime

TOKEN = "1.2." + "a" * 64


def _template_payload(**overrides) -> dict:
    payload = {
        "name": "Hardening Template",
        "subject": "Subject line",
        "sender_name": "Sender",
        "sender_email": "sender@example.com",
        "mailing_address": "123 Example Street, City",
        "html_body": "<p>Body {{unsubscribe_url}}</p>",
        "text_body": "Body {{unsubscribe_url}}",
    }
    payload.update(overrides)
    return payload


@pytest.mark.parametrize("field", ["name", "subject", "sender_name"])
@pytest.mark.parametrize("bad_value", ["Hello\nBcc: attacker@example.com", "Hello\rWorld", " x "])
def test_template_rejects_header_injection(field, bad_value):
    with pytest.raises(ValueError):
        TemplateInput(**_template_payload(**{field: bad_value}))


def test_template_accepts_clean_single_line_values():
    payload = TemplateInput(**_template_payload())
    assert payload.subject == "Subject line"


def test_mime_builder_requires_unsubscribe_token():
    with pytest.raises(ValueError, match="unsubscribe_token"):
        build_rfc_compliant_mime(
            from_name="Sender",
            from_address="sender@example.com",
            to_address="recipient@example.com",
            subject="Subject",
            html_body="<p>{{unsubscribe_url}}</p>",
            text_body="{{unsubscribe_url}}",
            unsubscribe_token="",
            domain="example.com",
            campaign_id=1,
        )


def test_mime_builder_uses_public_base_url():
    raw = build_rfc_compliant_mime(
        from_name="Sender",
        from_address="sender@example.com",
        to_address="recipient@example.com",
        subject="Subject",
        html_body="<p>{{unsubscribe_url}}</p>",
        text_body="{{unsubscribe_url}}",
        unsubscribe_token=TOKEN,
        domain="example.com",
        campaign_id=1,
        base_url="https://mail.example.com/",
    )
    assert f"https://mail.example.com/api/v1/unsubscribe/one-click/{TOKEN}".encode() in raw


def test_suppression_reason_cannot_be_downgraded(db):
    email = "severity@example.com"
    upsert_global_suppression(db, email, SuppressionReason.COMPLAINT, source="aws_sns")
    db.commit()
    upsert_global_suppression(db, email, SuppressionReason.UNSUBSCRIBE, source="link")
    db.commit()
    upsert_global_suppression(db, email, SuppressionReason.MANUAL, source="operator")
    db.commit()

    row = db.query(Suppression).filter(Suppression.email_normalized == normalize_email(email)).one()
    assert row.reason == SuppressionReason.COMPLAINT


def test_suppression_reason_upgrades_to_a_stronger_reason(db):
    email = "upgrade@example.com"
    upsert_global_suppression(db, email, SuppressionReason.MANUAL, source="operator")
    db.commit()
    upsert_global_suppression(db, email, SuppressionReason.HARD_BOUNCE, source="aws_sns")
    db.commit()

    row = db.query(Suppression).filter(Suppression.email_normalized == normalize_email(email)).one()
    assert row.reason == SuppressionReason.HARD_BOUNCE


def test_campaign_event_allows_missing_campaign(db):
    db.add(
        CampaignEvent(
            event_key="test:no-campaign",
            campaign_id=None,
            event_type="delivered",
            detail="untagged provider event",
        )
    )
    db.commit()
    assert db.query(CampaignEvent).filter_by(event_key="test:no-campaign").one().campaign_id is None


def test_contacts_search_and_pagination(db):
    for index in range(5):
        db.add(
            Contact(
                email=f"person{index}@example.com",
                email_normalized=normalize_email(f"person{index}@example.com"),
                display_name=f"Person {index}",
            )
        )
    db.commit()

    matched = list_contacts(q="person3", limit=None, offset=0, db=db)
    assert [row["email"] for row in matched] == ["person3@example.com"]

    first_page = list_contacts(q="example.com", limit=2, offset=0, db=db)
    second_page = list_contacts(q="example.com", limit=2, offset=2, db=db)
    assert len(first_page) == 2 and len(second_page) == 2
    assert {row["id"] for row in first_page}.isdisjoint({row["id"] for row in second_page})


def test_process_one_passes_unsubscribe_token_and_sender(db, sample_template, monkeypatch):
    from app.main import approve_campaign
    from app.models import Campaign, ConsentRecord, Contact
    from app.provider import ProviderResult
    from app.worker import enqueue_campaign, process_one

    purpose = "token_purpose"
    contact = Contact(
        email="token.recipient@example.com",
        email_normalized=normalize_email("token.recipient@example.com"),
    )
    db.add(contact)
    db.flush()
    db.add(
        ConsentRecord(
            contact_id=contact.id,
            source="web",
            consented_at=datetime.now(UTC),
            purpose=purpose,
            provenance="pytest",
        )
    )
    db.commit()

    campaign = Campaign(
        name="Token Campaign", template_id=sample_template.id, consent_purpose=purpose
    )
    db.add(campaign)
    db.commit()
    approve_campaign(campaign.id, db)
    enqueue_campaign(campaign.id, db)
    db.commit()

    captured: dict = {}

    class RecordingProvider:
        def dispatch(self, **kwargs):
            captured.update(kwargs)
            return ProviderResult(status="delivered", provider_message_id="recorded")

    monkeypatch.setattr("app.worker.get_email_provider", lambda name=None: RecordingProvider())

    assert process_one(db) is True

    assert captured["unsubscribe_token"], "worker must pass a signing token"
    assert captured["unsubscribe_token"].count(".") == 2
    assert captured["from_name"] == sample_template.sender_name
    assert captured["from_address"] == sample_template.sender_email
    assert captured["template_id"] == sample_template.id


def test_chunk_dispatch_passes_unsubscribe_token(db, sample_template, monkeypatch):
    from app.main import approve_campaign
    from app.models import ConsentRecord, Contact, OutboxMessage
    from app.provider import ProviderResult
    from app.worker import enqueue_campaign, process_chunk_decoupled

    purpose = "chunk_token_purpose"
    contact = Contact(
        email="chunk.recipient@example.com",
        email_normalized=normalize_email("chunk.recipient@example.com"),
    )
    db.add(contact)
    db.flush()
    db.add(
        ConsentRecord(
            contact_id=contact.id,
            source="web",
            consented_at=datetime.now(UTC),
            purpose=purpose,
            provenance="pytest",
        )
    )
    db.commit()

    campaign = Campaign(name="Chunk Token", template_id=sample_template.id, consent_purpose=purpose)
    db.add(campaign)
    db.commit()
    approve_campaign(campaign.id, db)
    enqueue_campaign(campaign.id, db)
    db.commit()

    outbox_ids = list(
        db.scalars(select(OutboxMessage.id).where(OutboxMessage.campaign_id == campaign.id)).all()
    )
    captured: list[dict] = []

    class RecordingProvider:
        def dispatch(self, **kwargs):
            captured.append(kwargs)
            return ProviderResult(status="accepted", provider_message_id="recorded")

    monkeypatch.setattr("app.worker.get_email_provider", lambda name=None: RecordingProvider())
    summary = process_chunk_decoupled(campaign.id, outbox_ids, db_session=db)

    assert summary["dispatched"] == 1
    assert captured[0]["unsubscribe_token"]
    assert captured[0]["from_name"] == sample_template.sender_name
    assert captured[0]["template_id"] == sample_template.id


def test_template_delete_conflicts_when_referenced(db, sample_template):
    from app.main import delete_template
    from app.models import Campaign

    campaign = Campaign(name="Uses Template", template_id=sample_template.id, consent_purpose="x")
    db.add(campaign)
    db.commit()

    with pytest.raises(HTTPException) as exc_info:
        delete_template(sample_template.id, db)
    assert exc_info.value.status_code == 409


def test_delivery_without_campaign_context_does_not_mutate_campaigns(db, sample_template):
    from app.models import Campaign, CampaignRecipient, CampaignRecipientStatus
    from app.suppression import synchronize_recipient_state

    campaign = Campaign(
        name="Guarded Campaign", template_id=sample_template.id, consent_purpose="x"
    )
    db.add(campaign)
    db.flush()
    recipient = CampaignRecipient(
        campaign_id=campaign.id,
        email_normalized=normalize_email("guarded@example.com"),
        unsubscribe_token="1.2." + "b" * 64,
        status=CampaignRecipientStatus.QUEUED.value,
    )
    db.add(recipient)
    db.commit()

    counts = synchronize_recipient_state(
        db,
        email_normalized=normalize_email("guarded@example.com"),
        new_status="delivered",
        campaign_id=None,
        outbox_id=None,
    )
    db.commit()
    db.refresh(recipient)

    assert counts == {"campaign_recipients": 0, "outbox_messages": 0}
    assert recipient.status == CampaignRecipientStatus.QUEUED.value


@pytest.mark.parametrize("result", ["accepted", "uncertain"])
def test_live_claim_review_and_feedback(db, sample_template, sample_contact, monkeypatch, result):
    import json
    from datetime import timedelta

    from app import worker
    from app.main import (
        CampaignApproval,
        CampaignDraft,
        approve_campaign,
        campaign_events,
        create_campaign,
        delete_campaign_events,
        preview_campaign,
        queue_mock_campaign,
    )
    from app.models import DispatchAttempt, OutboxMessage, OutboxStatus
    from app.provider import ProviderResult
    from app.settings import settings
    from app.webhooks.sns_router import process_sns_notification
    from app.webhooks.sns_verifier import register_sns_certificate
    from tests._test_rsa_keys import CERT_PEM
    from tests.test_phase3_sns_circuit_breaker import (
        TEST_CERT_URL,
        make_mock_delivery_payload,
        sign_mock_sns_payload,
    )

    monkeypatch.setattr(settings, "email_provider", "ses")
    monkeypatch.setattr(settings, "mail_from_address", sample_template.sender_email)
    campaign_id = create_campaign(
        CampaignDraft(
            name="Live review", template_id=sample_template.id, consent_purpose="monthly_newsletter"
        ),
        db,
    )["id"]
    review = preview_campaign(campaign_id, db)
    approval = CampaignApproval(
        **{k: review[k] for k in ("provider", "sender_email", "review_digest")},
        recipient_count=review["eligible_count"],
    )
    with pytest.raises(HTTPException) as missing:
        approve_campaign(campaign_id, db)
    assert missing.value.status_code == 409
    approve_campaign(campaign_id, db, approval)
    with pytest.raises(HTTPException) as wrong_queue:
        queue_mock_campaign(campaign_id, db)
    assert wrong_queue.value.status_code == 409
    assert worker.enqueue_campaign(campaign_id, db) == 1
    db.commit()
    msg = db.scalar(select(OutboxMessage).where(OutboxMessage.campaign_id == campaign_id))

    class Provider:
        def account_limits(self):
            return (5, 100, 100, datetime.now(UTC))

        def dispatch(self, **args):
            assert db.get(OutboxMessage, args["outbox_id"]).status == OutboxStatus.DISPATCHING
            assert db.scalar(select(DispatchAttempt.id).where(DispatchAttempt.outbox_id == msg.id))
            assert args["mailing_address"] == sample_template.mailing_address
            return ProviderResult(result, "ses-test" if result == "accepted" else "")

    monkeypatch.setattr(worker, "get_email_provider", lambda name: Provider())
    assert worker.process_one(db)
    db.commit()
    assert msg.status == OutboxStatus(result)
    assert msg.delivered_at is None
    assert not worker.process_one(db, datetime.now(UTC) + timedelta(hours=1))

    register_sns_certificate(TEST_CERT_URL, CERT_PEM)
    envelope = make_mock_delivery_payload(sample_contact.email_normalized, campaign_id, msg.id)
    body = json.loads(envelope["Message"])
    body["mail"]["messageId"] = "ses-test"
    envelope["Message"] = json.dumps(body)
    envelope = sign_mock_sns_payload(envelope)
    raw = json.dumps(envelope).encode()
    monkeypatch.setattr(settings, "sns_topic_arn", "another-topic")
    with pytest.raises(HTTPException) as wrong_topic:
        process_sns_notification(raw, db)
    assert wrong_topic.value.status_code == 403
    monkeypatch.setattr(settings, "sns_topic_arn", envelope["TopicArn"])
    assert process_sns_notification(raw, db)["recipients_processed"] == 1
    db.refresh(msg)
    assert msg.status == OutboxStatus.DELIVERED and msg.delivered_at
    delete_campaign_events(campaign_id, db)
    assert campaign_events(campaign_id, db) == []
    assert process_sns_notification(raw, db)["recipients_processed"] == 0


def test_provider_switch_never_releases_mock_jobs(db, sample_template, sample_contact, monkeypatch):
    from app.main import approve_campaign
    from app.worker import enqueue_campaign, process_one

    campaign = Campaign(
        name="Mock campaign", template_id=sample_template.id, consent_purpose="monthly_newsletter"
    )
    db.add(campaign)
    db.commit()
    approve_campaign(campaign.id, db)
    enqueue_campaign(campaign.id, db)
    db.commit()
    monkeypatch.setattr("app.settings.settings.email_provider", "ses")
    assert not process_one(db)


def test_stale_live_claim_is_held(db, sample_template):
    from datetime import timedelta

    from app.models import OutboxMessage, OutboxStatus
    from app.worker import sweep_stale_dispatching

    c = Campaign(
        name="Held", template_id=sample_template.id, consent_purpose="news", provider="ses"
    )
    db.add(c)
    db.flush()
    msg = OutboxMessage(
        campaign_id=c.id,
        provider="ses",
        status=OutboxStatus.DISPATCHING,
        email_normalized="test@example.org",
        idempotency_key="held",
        updated_at=datetime.now(UTC) - timedelta(days=1),
    )
    db.add(msg)
    db.commit()
    assert sweep_stale_dispatching(db) == 1
    db.refresh(msg)
    assert msg.status == OutboxStatus.UNCERTAIN


@pytest.mark.parametrize(
    "raw",
    [
        "postgres://u:p@db.internal:5432/bms",
        "postgresql://u:p@db.internal:5432/bms",
        "postgresql+psycopg://u:p@db.internal:5432/bms",
    ],
)
def test_managed_database_urls_use_psycopg_driver(raw, monkeypatch):
    from app.settings import Settings

    monkeypatch.setenv("DATABASE_URL", raw)
    assert Settings().database_url == "postgresql+psycopg://u:p@db.internal:5432/bms"
