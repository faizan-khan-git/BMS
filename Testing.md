# Testing strategy

The automated test suite is implemented in `backend/tests/` and runs with `pytest`. It covers all 15 critical scenarios below, unit utilities (email normalization, formula injection defense, rate limiting, token cryptography, template sanitization), inbound signed provider webhooks, production hardening, and a PostgreSQL-only regression layer.

- The default suite runs with SQLite. Set `TEST_POSTGRES_URL` to include the PostgreSQL tests in the same run.
- PostgreSQL regression suite: `tests/test_postgres_regressions.py` adds 8 tests and is enabled by setting `TEST_POSTGRES_URL`. It verifies foreign keys, PostgreSQL enums, bulk enqueue SQL, claim exclusivity, nullable campaign events, template deletion conflicts, and suppression severity.
- CI runs Alembic against a PostgreSQL 16 service and then executes both layers.

## Test layers

- Unit (`tests/test_unit.py`): address normalization, consent eligibility, suppression precedence, formula injection defense, template sanitization, rate limiter window sliding.
- Critical Scenarios (`tests/test_critical_scenarios.py`): all 15 critical path invariants tested against SQLite database sessions.
- Production Hardening (`tests/test_production_hardening.py`): header-injection rejection, mandatory unsubscribe tokens, public base URL, suppression severity, contact pagination, template delete conflict, worker token propagation.
- PostgreSQL Regressions (`tests/test_postgres_regressions.py`): PostgreSQL-only failure modes.
- Inbound Webhooks (`tests/test_webhooks.py`): HMAC-SHA256 signature verification, rejection of unsigned/forged requests without state change, bounce/complaint/unsub ingestion, replay deduplication.
- UI: accessible navigation, keyboard flow, live preview, in-app modal confirmation, search/filter, and empty/error states.
- Security: CSRF/session, upload limits, HTML sanitization, token replay, log redaction, export formula injection defense.
- Operational: rate capping, quota pause, emergency pause/cancel controls, idempotent outbox.

## Critical scenarios

1. Importing a suppressed address does not clear suppression or make it eligible.
2. Unsubscribe after enqueue prevents dispatch.
3. Hard bounce and complaint events suppress the address, including on duplicate event delivery.
4. Missing consent or purpose excludes the contact and explains why.
5. Provider timeout does not create duplicate delivery on retry.
6. Quota exhaustion pauses the worker and does not silently drop recipients.
7. Invalid provider webhook signature changes no state.
8. Campaign content/audience snapshot is immutable after approval, except dispatch-time suppression removal.
9. Mock mode has no network path to a real provider.
10. Reports do not label provider acceptance as delivery.
11. Manual contact deletion redacts snapshots/outbox data, invalidates previews, and preserves an existing suppression.
12. Unsubscribe GET does not mutate state; signed POST is idempotent and globally suppresses the address.
13. Campaign event deletion is explicit and leaves audited evidence in the separate audit log.
14. Pausing a campaign leaves pending/retry outbox rows untouched, and the worker does not process them until resume.
15. Cancelling a campaign marks its pending/retry rows terminal so the worker cannot later process them.

## Local verification

Follow `SETUP_GUIDE.md` with Python 3.12 and PostgreSQL. CI verifies migrations against PostgreSQL 16, starts the production Compose services, checks HTTPS and worker health, audits the running application configuration, and scans the runtime images for high and critical known vulnerabilities.

## Production rehearsal on 12 December 2026

The local Linux ARM64 rehearsal used synthetic contacts, a private test certificate authority and the mock mail provider. All 258 tests passed with PostgreSQL 16 enabled. The stack migrated a fresh database and served the compiled frontend over HTTPS. Chrome verified MFA, navigation at desktop and mobile widths, session restoration, and sign-out. The campaign check verified list-scoped consent, approval, duplicate enqueue prevention, worker delivery, CSV export and global one-click unsubscribe. An independent PostgreSQL backup and restore reproduced table counts for a campaign with 40,000 synthetic contacts and 40,000 outbox records.

Trivy reported zero known vulnerabilities across the following runtime images. The identifiers are configuration digests from the scan. Repeat the scans for the images and platform selected for deployment.

| Service | Scanned image configuration digest |
| --- | --- |
| Web, worker and migration job | `sha256:b91ad996d00afe07663b33ea7eea7b06d1535c2b9260b58e5088ec33edf48aaa` |
| PostgreSQL | `sha256:7edc8f9da34d6815a99ca44b23be057ec6cb9f370a2f200fcf40b917c85a9dfe` |
| PgBouncer | `sha256:c84dce773dbb6b3101a237c18b680891578064ab541c066c4c57eaa50c8a5783` |
| Redis | `sha256:01c075562d5570f11c7f9039c49f1d549ad0a7cb259704a31c570f0e1d83daf5` |
| Caddy | `sha256:e97567fbe1966aacd1b8bf150e16921ae6bf65a45885528b5cc6edd06b8cb65d` |
