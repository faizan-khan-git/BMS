from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.auth import audit, get_db
from app.circuit_breaker import DeliverabilityCircuitBreaker
from app.models import (
    CampaignEvent,
    OutboxMessage,
    OutboxStatus,
    SuppressionReason,
    normalize_email,
)
from app.settings import settings
from app.suppression import synchronize_recipient_state, upsert_global_suppression
from app.webhooks.sns_verifier import (
    validate_signing_cert_url,
    validate_subscribe_url,
    verify_sns_signature,
)

router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def _extract_ses_tag(tags: Any, tag_name: str) -> int | None:
    """Extracts integer tag value from SES EmailTags formats."""
    if not isinstance(tags, dict):
        return None

    # Format 1: direct key-value {"campaign_id": "1"} or {"campaign_id": ["1"]}
    val = tags.get(tag_name)
    if val is not None:
        if isinstance(val, list) and len(val) > 0:
            val = val[0]
        try:
            return int(val)
        except (ValueError, TypeError):
            pass

    # Format 2: ses:tags list [{"Name": "campaign_id", "Value": "1"}]
    ses_tags = tags.get("ses:tags")
    if isinstance(ses_tags, list):
        for item in ses_tags:
            if isinstance(item, dict) and item.get("Name") == tag_name:
                item_val = item.get("Value")
                if item_val is not None:
                    try:
                        return int(item_val)
                    except (ValueError, TypeError):
                        pass

    return None


def process_sns_notification(raw_body: bytes, db: Session) -> dict[str, Any]:
    """Synchronous core processor for AWS SNS HTTP/HTTPS notifications.

    Decoupled from async Request reading to allow both FastAPI routing and direct synchronous test execution.
    """
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON payload") from exc

    if not isinstance(payload, dict):
        raise HTTPException(400, "Expected an SNS envelope")
    if (
        settings.sns_topic_arn
        or settings.app_env == "production"
        or settings.email_provider == "ses"
    ):
        if not settings.sns_topic_arn or payload.get("TopicArn") != settings.sns_topic_arn:
            raise HTTPException(403, "Unexpected SNS topic")
    msg_type = payload.get("Type")
    if not msg_type:
        raise HTTPException(status_code=400, detail="Missing SNS message Type")

    # 1. Strict Security & SSRF Defense on SigningCertURL
    cert_url = payload.get("SigningCertURL", "")
    try:
        validate_signing_cert_url(cert_url)
    except ValueError as exc:
        audit(db, "webhooks.rejected", detail=f"invalid_cert_url:{exc}")
        db.commit()
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # 2. Cryptographic Signature Verification
    try:
        verified = verify_sns_signature(payload)
    except httpx.HTTPError as exc:
        raise HTTPException(503, "SNS certificate service unavailable") from exc
    if not verified:
        audit(db, "webhooks.rejected", detail="invalid_sns_signature")
        db.commit()
        raise HTTPException(status_code=403, detail="Invalid AWS SNS cryptographic signature")

    # 3. Handle SubscriptionConfirmation
    if msg_type == "SubscriptionConfirmation":
        subscribe_url = payload.get("SubscribeURL", "")
        try:
            validate_subscribe_url(subscribe_url)
            if settings.sns_topic_arn:
                from urllib.parse import parse_qs, urlsplit

                query = parse_qs(urlsplit(subscribe_url).query)
                if (
                    query.get("Action") != ["ConfirmSubscription"]
                    or query.get("TopicArn") != [settings.sns_topic_arn]
                    or not payload.get("Token")
                    or query.get("Token") != [payload["Token"]]
                ):
                    raise ValueError("Subscription confirmation does not match the trusted topic")
        except ValueError as exc:
            audit(db, "webhooks.rejected", detail=f"invalid_subscribe_url:{exc}")
            db.commit()
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        topic_arn = payload.get("TopicArn", "")
        # Auto-confirm subscription
        if settings.email_provider == "mock":
            # Mock mode: auto-confirm directly without outbound network request
            audit(db, "sns.subscription_confirmed", detail=f"topic={topic_arn};mode=mock")
            db.commit()
            return {"status": "confirmed", "mode": "mock", "topic_arn": topic_arn}
        else:
            # Live mode: execute GET request to SubscribeURL
            try:
                resp = httpx.get(subscribe_url, timeout=5.0, follow_redirects=False)
                resp.raise_for_status()
                audit(
                    db,
                    "sns.subscription_confirmed",
                    detail=f"topic={topic_arn};status={resp.status_code}",
                )
                db.commit()
                return {"status": "confirmed", "mode": "live", "topic_arn": topic_arn}
            except Exception as exc:
                audit(
                    db,
                    "sns.confirmation_failed",
                    detail=f"topic={topic_arn};error={type(exc).__name__}",
                )
                db.commit()
                raise HTTPException(
                    status_code=502, detail="Subscription confirmation failed"
                ) from exc

    # 4. Handle UnsubscribeConfirmation
    if msg_type == "UnsubscribeConfirmation":
        topic_arn = payload.get("TopicArn", "")
        audit(db, "sns.unsubscribe_confirmed", detail=f"topic={topic_arn}")
        db.commit()
        return {"status": "unsubscribed", "topic_arn": topic_arn}

    # 5. Handle Notification (SES event)
    if msg_type == "Notification":
        raw_message = payload.get("Message", "")
        if isinstance(raw_message, str):
            try:
                message = json.loads(raw_message)
            except Exception:
                message = {"raw": raw_message}
        elif isinstance(raw_message, dict):
            message = raw_message
        else:
            message = {}

        if not isinstance(message, dict) or not isinstance(message.get("mail", {}), dict):
            raise HTTPException(400, "Invalid SES notification")
        event_type = message.get("eventType") or message.get("notificationType") or "unknown"
        mail = message.get("mail", {})
        tags = mail.get("tags", {})
        campaign_id = _extract_ses_tag(tags, "campaign_id")
        outbox_id = _extract_ses_tag(tags, "outbox_id")
        sns_id = payload.get("MessageId")
        if not isinstance(sns_id, str) or not sns_id or len(sns_id) > 128:
            raise HTTPException(400, "Invalid SNS message identifier")
        provider_id = mail.get("messageId")
        recipients = mail.get("destination", [])
        kind, state, reason = "", None, None
        detail = ""
        if event_type == "Bounce":
            bounce = message.get("bounce", {})
            entries = bounce.get("bouncedRecipients", [])
            recipients = [r["emailAddress"] for r in entries if r.get("emailAddress")] or recipients
            detail = (entries[0].get("diagnosticCode") if entries else None) or bounce.get(
                "bounceSubType", "bounce"
            )
            if bounce.get("bounceType") == "Permanent":
                kind, state, reason = "hard_bounce", "bounced", SuppressionReason.HARD_BOUNCE
            else:
                kind, state = "soft_bounce", "failed"
        elif event_type == "Complaint":
            complaint = message.get("complaint", {})
            recipients = [
                r["emailAddress"]
                for r in complaint.get("complainedRecipients", [])
                if r.get("emailAddress")
            ] or recipients
            detail = "Spam complaint: " + str(complaint.get("complaintFeedbackType", "abuse"))
            kind, state, reason = "complaint", "complained", SuppressionReason.COMPLAINT
        elif event_type == "Delivery":
            recipients = message.get("delivery", {}).get("recipients") or recipients
            kind, state = "delivered", "delivered"
        elif event_type == "Send":
            kind, state = "accepted", "accepted"
        elif event_type in {"Reject", "Rendering Failure"}:
            kind, state = "failed", "failed"
            detail = event_type
        elif event_type == "DeliveryDelay":
            kind = "delivery_delay"
        event_provider = "ses" if settings.sns_topic_arn or settings.app_env == "production" else settings.email_provider
        processed_count = 0
        for email in recipients if kind else []:
            try:
                address = normalize_email(email)
            except (ValueError, TypeError):
                continue
            query = select(OutboxMessage).where(
                OutboxMessage.email_normalized == address,
                OutboxMessage.provider == event_provider,
            )
            if outbox_id is not None:
                query = query.where(OutboxMessage.id == outbox_id)
            elif provider_id:
                query = query.where(OutboxMessage.provider_message_id == provider_id)
            elif event_provider == "ses" or campaign_id is None:
                query = query.where(False)
            if campaign_id is not None:
                query = query.where(OutboxMessage.campaign_id == campaign_id)
            job = db.scalar(query.with_for_update().execution_options(populate_existing=True))
            if (
                job
                and event_provider == "ses"
                and (
                    not provider_id
                    or job.status in (OutboxStatus.PENDING, OutboxStatus.SUPPRESSED)
                    or job.provider_message_id not in (None, provider_id)
                )
            ):
                job = None
            prefix = "sns:" + event_type.lower() + ":"
            digest = hashlib.sha256((sns_id + ":" + address).encode()).hexdigest()
            key = prefix + digest
            old_key = prefix + sns_id + ":" + email
            if db.scalar(select(CampaignEvent.id).where(CampaignEvent.event_key == old_key)):
                continue
            insert = (
                postgresql.insert if db.get_bind().dialect.name == "postgresql" else sqlite.insert
            )
            stmt = insert(CampaignEvent).values(
                event_key=key,
                campaign_id=job.campaign_id if job else None,
                outbox_id=job.id if job else None,
                event_type=kind,
                detail=str(detail)[:300],
            )
            if not db.scalar(
                stmt.on_conflict_do_nothing(index_elements=["event_key"]).returning(
                    CampaignEvent.id
                )
            ):
                continue
            if reason:
                upsert_global_suppression(
                    db, address, reason, source="aws_sns", detail=str(detail)[:300]
                )
            if job:
                if provider_id:
                    job.provider_message_id = provider_id
                    db.flush()
                if state:
                    synchronize_recipient_state(
                        db, address, state, job.campaign_id, job.id, str(detail)
                    )
                if reason:
                    DeliverabilityCircuitBreaker.evaluate_campaign(db, campaign_id=job.campaign_id)
            processed_count += 1
        audit(
            db,
            "sns.notification_processed",
            detail=f"event_type={event_type};campaign_id={campaign_id};processed={processed_count}",
        )
        db.commit()
        return {
            "status": "processed",
            "event_type": event_type,
            "recipients_processed": processed_count,
        }

    return {"status": "ignored", "reason": f"unhandled_message_type_{msg_type}"}


@router.post("/aws-sns")
async def aws_sns_webhook(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Ingests AWS SNS notifications for Amazon SES events (Bounce, Complaint, Delivery).

    Performs strict SSRF defense, dual-mode RSA signature verification, and sub-second suppression sync.
    """
    raw_body = await request.body()
    return process_sns_notification(raw_body, db)
