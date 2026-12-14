# Production deployment

This application ships two deployable modes:

1. **Mock mode** (`EMAIL_PROVIDER=mock`) — full workflow, no external email.
2. **Amazon SES mode** (`EMAIL_PROVIDER=ses`) — real permission-based delivery with
   signed provider events.

Production startup validation refuses to boot when the configuration is unsafe.

## What the production stack contains

`docker-compose.prod.yml` defines six services:

| Service | Role |
|---|---|
| `migrate` | One-shot `alembic upgrade head`; must succeed before web/worker start |
| `web` | FastAPI + compiled React UI, bound to `127.0.0.1:8000` |
| `worker` | Outbox dispatcher (`python -m app.worker`) with claim/lease and retry sweeps |
| `pgbouncer` | Transaction-mode pooler on `127.0.0.1:6432` |
| `postgres` | PostgreSQL 16, private network only |
| `redis` | Redis 7 for ISP token buckets, private network only |

`docker-compose.tls.yml` adds Caddy for automatic HTTPS and a strict CSP.
AWS SNS requires a public HTTPS endpoint, so the TLS overlay (or an equivalent
load balancer) is **mandatory** for real bounce/complaint ingestion.

## Required configuration

Create the Docker secret files first:

```bash
python backend/scripts/generate_prod_secrets.py --output-dir ./secrets
```

The generator writes the operator bootstrap credentials, stable signing keys, PostgreSQL administrator password, restricted runtime URL, and PgBouncer user list into the private secrets directory. It refuses to overwrite an existing set. Enroll the TOTP secret and move the initial password to the operator's password manager. Linux bind-mounted service files can be read by the individual containers through their mounts. Keep the enclosing directory at mode 0700 and provision equivalent ACLs on Windows.

Existing installations must preserve the current PostgreSQL password, unsubscribe signing key and operator credentials. Before upgrading, provision a separate `bms_runtime` login password in the secret manager, put its PgBouncer connection string in `database_url.txt` and its matching entry in `secrets/userlist.txt`. The migration job creates the runtime role and grants access to BMS tables. The web and worker receive only the runtime URL. Stop old workers before migrating and retain a tested pre-upgrade backup.

Export runtime configuration (or place it in a `.env` used by Compose):

```bash
export PUBLIC_BASE_URL="https://mail.example.com"
export MAIL_FROM_NAME="Example News"
export MAIL_FROM_ADDRESS="news@example.com"
export MAIL_FROM_DOMAIN="bounces.example.com"
export CUSTOM_MAIL_FROM_DOMAIN="bounces.example.com"
export REPLY_TO_ADDRESS="support@example.com"

export EMAIL_PROVIDER="ses"
export SES_CONFIGURATION_SET="bms-events"
export SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:bms-events"
export OPERATOR_TEST_ADDRESS="operator@example.com"
export MAX_SENDS_PER_SECOND=1 MAX_SENDS_PER_DAY=200
export SES_IP_POOL=""            # optional dedicated pool name
export AWS_REGION="us-east-1"
```

Provider failure conditions enforced at startup when `APP_ENV=production`:

| Setting | Requirement |
|---|---|
| `DEBUG` | must be `false` |
| `SECRET_KEY`, `UNSUBSCRIBE_SIGNING_KEY`, `WEBHOOK_SIGNING_SECRET` | unique, ≥32 chars, not placeholders |
| `OPERATOR_PASSWORD_HASH` | configured |
| `OPERATOR_TOTP_SECRET` | configured (operator MFA) |
| `SECURE_COOKIES` | `true` |
| `PUBLIC_BASE_URL` | `https://` URL |
| `SES_CONFIGURATION_SET` | required when `EMAIL_PROVIDER=ses` |
| `MAIL_FROM_ADDRESS` / `MAIL_FROM_DOMAIN` | must not use `example.test` when `EMAIL_PROVIDER=ses` |

AWS credentials are **not** placed in environment variables. Attach an instance
role or task role with `ses:SendEmail` for the permitted identity and `ses:GetAccount` to read the regional account limits.

## Amazon SES prerequisites

Complete these in AWS before enabling `EMAIL_PROVIDER=ses`:

1. Verify the sending domain and the MAIL FROM subdomain; publish SPF, DKIM,
   and DMARC (`backend/scripts/verify_domain_dns.py` checks published records using the SES DKIM selectors).
2. Request production access to leave the SES sandbox.
3. Create a configuration set with an SNS event destination for
   `SEND`, `DELIVERY`, `BOUNCE`, `COMPLAINT`, `REJECT`, and `RENDERING_FAILURE`.
4. Ensure the SNS topic can reach `${PUBLIC_BASE_URL}/webhooks/aws-sns`
   over the public internet. The endpoint auto-confirms the subscription using
   `SubscribeURL` after strict host validation.
5. Set `MAIL_FROM_ADDRESS` to an address on the verified domain and
   `MAIL_FROM_DOMAIN` to the MAIL FROM subdomain.

Before upgrading or subscribing a production endpoint, set the trusted SNS topic to signature version 2. Production BMS requires SHA-256 for subscription confirmations and feedback. Use an AWS CLI session configured for the topic's Region.

```bash
aws sns set-topic-attributes --topic-arn "$SNS_TOPIC_ARN" --attribute-name SignatureVersion --attribute-value 2
aws sns get-topic-attributes --topic-arn "$SNS_TOPIC_ARN" --query Attributes.SignatureVersion --output text
```

Verify the command returns `2`. BMS verifies each signature, checks the topic and handles repeat deliveries idempotently. Hard bounces and complaints are inserted into the
global suppression ledger and evaluated by the deliverability circuit breaker.

## Launch sequence

```bash
export APP_DOMAIN=mail.example.com ACME_EMAIL=ops@example.com
compose=(docker compose -f docker-compose.prod.yml -f docker-compose.tls.yml)

docker build -t "${BMS_IMAGE:-bms:production}" .
"${compose[@]}" build postgres redis pgbouncer caddy
"${compose[@]}" up -d --no-build --wait
"${compose[@]}" ps
curl -fsS "${PUBLIC_BASE_URL}/ready"
"${compose[@]}" exec -T worker python -m app.worker --health
```

`/ready` returns HTTP 503 when PostgreSQL is unreachable, and in production also
when Redis is unreachable (throttling would otherwise silently degrade).

## Operational checklist before the first real campaign

- [ ] `python backend/scripts/security_audit.py` passes with `EMAIL_PROVIDER=ses`.
- [ ] `pytest` passes, including `tests/test_postgres_regressions.py`.
- [ ] Domain shows SPF pass, DKIM pass, DMARC alignment.
- [ ] Send one message to an operator mailbox and confirm:
      `List-Unsubscribe`, `List-Unsubscribe-Post: List-Unsubscribe=One-Click`,
      correct `Return-Path`, and a working one-click URL.
- [ ] Trigger a test bounce/complaint through SES and confirm suppression appears.
- [ ] Confirm `MAX_SENDS_PER_MINUTE`, `MAX_CAMPAIGN_RECIPIENTS`, and per-ISP
      token buckets match the approved sending plan.
- [ ] Enable automated PostgreSQL backups and rehearse a restore.
- [ ] Configure log shipping and alerting on `/system/alerts` output.
- [ ] Keep the unsubscribe signing key stable for already delivered links. Verify credential recovery and rotation procedures.

## Rollback

1. Pause or cancel the campaign in the UI (audited).
2. Set `EMAIL_PROVIDER=mock` and recreate web/worker to stop external sending.
3. Keep the worker stopped during a binary or database rollback. Revision `0011_live_dispatch` introduces durable submission evidence. To return to an earlier schema, restore the verified pre-upgrade backup into an isolated database and reconcile all later sends and suppressions before any dispatch resumes.

## Dispatch and feedback

The operator reviews the provider, sender and list-specific audience before approval. A mock campaign stays bound to mock delivery after a provider switch. The worker enforces the campaign schedule and shared rolling limits. A configured operator-test campaign uses the same consent and suppression checks.

The worker commits each SES submission intent before contacting AWS. After an ambiguous response or worker crash, the job enters `UNCERTAIN`. Keep that job on hold and reconcile it against signed SES feedback using its outbox tag and provider message ID. A late signed notification can resolve the job. Investigate `ses_feedback_overdue`, SNS subscription health and SES event destination settings before resuming campaign traffic. Increasing the caps requires a separate volume and deliverability review.
