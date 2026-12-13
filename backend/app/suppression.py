from __future__ import annotations

import hashlib
import hmac
from datetime import UTC, datetime

from sqlalchemy import case, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.models import (
    CampaignRecipient,
    CampaignRecipientStatus,
    OutboxMessage,
    OutboxStatus,
    Suppression,
    SuppressionReason,
    normalize_email,
)
from app.settings import settings


def make_unsubscribe_token(campaign_id: int, contact_id: int, email_normalized: str) -> str:
    payload = f"v1:{campaign_id}:{contact_id}:{email_normalized}"
    signature = hmac.new(
        settings.unsubscribe_signing_key.encode(), payload.encode(), hashlib.sha256
    ).hexdigest()
    return f"{campaign_id}.{contact_id}.{signature}"


def verify_unsubscribe_token(
    token: str, campaign_id: int, contact_id: int, email_normalized: str
) -> bool:
    expected = make_unsubscribe_token(campaign_id, contact_id, email_normalized)
    return hmac.compare_digest(token, expected)


def _reason_severity(reason: SuppressionReason) -> int:
    """Higher wins so a later weaker event cannot erase stronger evidence."""
    return {
        SuppressionReason.MANUAL: 1,
        SuppressionReason.UNSUBSCRIBE: 2,
        SuppressionReason.HARD_BOUNCE: 3,
        SuppressionReason.COMPLAINT: 4,
    }[reason]


def _stored_severity():
    return case(
        (Suppression.reason == SuppressionReason.COMPLAINT, 4),
        (Suppression.reason == SuppressionReason.HARD_BOUNCE, 3),
        (Suppression.reason == SuppressionReason.UNSUBSCRIBE, 2),
        else_=1,
    )


def upsert_global_suppression(
    db: Session,
    email: str,
    reason: SuppressionReason | str,
    source: str = "aws_sns",
    detail: str | None = None,
) -> str:
    """Inserts a global suppression or upgrades it when the new reason is stronger.

    The first suppression timestamp is preserved. A later, weaker event (for
    example an unsubscribe after a spam complaint) never downgrades the stored
    reason, so suppression evidence cannot be erased.
    """
    try:
        norm_email = normalize_email(email)
    except ValueError:
        norm_email = email.strip().lower()

    if isinstance(reason, str):
        mapping = {
            "bounce": SuppressionReason.HARD_BOUNCE,
            "hard_bounce": SuppressionReason.HARD_BOUNCE,
            "bounced": SuppressionReason.HARD_BOUNCE,
            "complaint": SuppressionReason.COMPLAINT,
            "complained": SuppressionReason.COMPLAINT,
            "unsubscribe": SuppressionReason.UNSUBSCRIBE,
            "manual": SuppressionReason.MANUAL,
        }
        reason_enum = mapping.get(reason.lower(), SuppressionReason.HARD_BOUNCE)
    else:
        reason_enum = reason

    new_severity = _reason_severity(reason_enum)
    dialect_name = db.bind.dialect.name if db.bind else "postgresql"
    if dialect_name == "postgresql":
        stmt = (
            postgresql.insert(Suppression)
            .values(
                email_normalized=norm_email,
                reason=reason_enum,
                source=source,
                detail=detail,
            )
            .on_conflict_do_update(
                index_elements=["email_normalized"],
                set_={
                    "reason": reason_enum,
                    "source": source,
                    "detail": detail,
                },
                where=_stored_severity() < new_severity,
            )
        )
        db.execute(stmt)
    elif dialect_name == "sqlite":
        stmt = (
            sqlite.insert(Suppression)
            .values(
                email_normalized=norm_email,
                reason=reason_enum,
                source=source,
                detail=detail,
            )
            .on_conflict_do_update(
                index_elements=["email_normalized"],
                set_={
                    "reason": reason_enum,
                    "source": source,
                    "detail": detail,
                },
                where=_stored_severity() < new_severity,
            )
        )
        db.execute(stmt)
    else:
        existing = db.scalar(select(Suppression).where(Suppression.email_normalized == norm_email))
        if existing is None:
            db.add(
                Suppression(
                    email_normalized=norm_email,
                    reason=reason_enum,
                    source=source,
                    detail=detail,
                )
            )
        elif _reason_severity(existing.reason) < new_severity:
            existing.reason = reason_enum
            existing.source = source
            existing.detail = detail

    return norm_email


def synchronize_recipient_state(
    db: Session,
    email_normalized: str,
    new_status: str,  # "bounced", "complained", "delivered", etc.
    campaign_id: int | None = None,
    outbox_id: int | None = None,
    error_detail: str | None = None,
) -> dict[str, int]:
    """Synchronizes matching records in campaign_recipients and outbox_messages (< 1ms)."""
    status_lower = new_status.lower()
    if status_lower in {"bounced", "bounce", "hard_bounce"}:
        cr_status = CampaignRecipientStatus.BOUNCED.value
        ob_status = OutboxStatus.BOUNCED
    elif status_lower in {"complained", "complaint"}:
        cr_status = CampaignRecipientStatus.COMPLAINED.value
        ob_status = OutboxStatus.COMPLAINED
    elif status_lower in {"delivered"}:
        cr_status = CampaignRecipientStatus.DISPATCHED.value
        ob_status = OutboxStatus.DELIVERED
    elif status_lower in {"accepted"}:
        cr_status = CampaignRecipientStatus.DISPATCHED.value
        ob_status = OutboxStatus.ACCEPTED
    else:
        cr_status = status_lower
        ob_status = OutboxStatus.FAILED

    unchanged = {"campaign_recipients": 0, "outbox_messages": 0}
    if outbox_id is None and campaign_id is None:
        return unchanged
    query = select(OutboxMessage).where(OutboxMessage.email_normalized == email_normalized)
    if outbox_id is not None:
        query = query.where(OutboxMessage.id == outbox_id)
    if campaign_id is not None:
        query = query.where(OutboxMessage.campaign_id == campaign_id)
    message = db.scalar(query.with_for_update().execution_options(populate_existing=True))
    if message is None:
        return unchanged
    priority = {
        OutboxStatus.ACCEPTED: 1,
        OutboxStatus.FAILED: 2,
        OutboxStatus.DELIVERED: 3,
        OutboxStatus.BOUNCED: 4,
        OutboxStatus.COMPLAINED: 5,
    }
    if priority.get(message.status, 0) > priority.get(ob_status, 0):
        return unchanged
    now = datetime.now(UTC)
    message.status = ob_status
    message.accepted_at = message.accepted_at or now
    if ob_status != OutboxStatus.ACCEPTED:
        message.feedback_at = now
    if ob_status == OutboxStatus.DELIVERED:
        message.delivered_at = message.delivered_at or now
    message.last_error = (
        (error_detail or status_lower)[:200]
        if ob_status not in (OutboxStatus.ACCEPTED, OutboxStatus.DELIVERED)
        else None
    )
    cr = db.execute(
        update(CampaignRecipient)
        .where(
            CampaignRecipient.campaign_id == message.campaign_id,
            CampaignRecipient.email_normalized == email_normalized,
        )
        .values(status=cr_status)
    )
    return {"campaign_recipients": cr.rowcount, "outbox_messages": 1}
