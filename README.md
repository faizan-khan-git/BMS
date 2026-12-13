# Bulk Mail Management System (BMS)

Internal campaign operations tool for one developer/operator. It is designed only for permission-based campaigns. The initial provider is a local mock: sending to real recipients is deliberately unavailable until a provider and compliance controls are reviewed and explicitly configured.

## Project status

The application supports both a local mock provider and a production Amazon SES
path. It includes operator login with optional TOTP MFA, consent-aware CSV
intake, global suppression and unsubscribe handling, sanitized templates,
campaign eligibility review and approval snapshots, a claimed/leased outbox
worker, signed SNS event ingestion, reports, exports, and manual data deletion.

The test suite includes PostgreSQL regression tests for foreign keys, enums, bulk
enqueue SQL, claim exclusivity, and untagged provider events. The production
Compose stack runs a migration job, the web service, and a dedicated worker.

Real sending is enabled only by explicitly setting `EMAIL_PROVIDER=ses` with a
verified domain, a configuration set, and AWS credentials from an instance role.
The default remains `mock`; no email leaves the machine until you opt in.

## Stack

- UI: React, TypeScript, Vite, Tailwind CSS
- API: Python 3.12, FastAPI, Pydantic settings
- Persistence: PostgreSQL 16 via SQLAlchemy/Alembic, PgBouncer transaction pooling
- Jobs: PostgreSQL outbox with claim/lease worker; Redis 7 for ISP token buckets
- Email: provider interface with deterministic mock and Amazon SES v2
- Delivery events: AWS SNS webhook with RSA signature verification and SSRF defense
- Local orchestration: Docker Compose (dev dependencies) and `docker-compose.prod.yml`

## Quick start (Docker)

1. Start Docker Desktop.
2. Generate secrets: `python backend/scripts/generate_prod_secrets.py --output-dir ./secrets`
3. Enroll the generated TOTP secret in the operator's authenticator. The initial password is in the private provisioning directory.
4. Start the local mock stack with `docker compose -f docker-compose.prod.yml -f docker-compose.local.yml up --build -d`.
5. Open `http://localhost:8000` and sign in.

For the legacy host-based development flow, see [`SETUP_GUIDE.md`](SETUP_GUIDE.md).

Production deployment, SES prerequisites, TLS, and the launch checklist are in
[`DEPLOYMENT.md`](DEPLOYMENT.md). Apply migrations with
`docker compose -f docker-compose.prod.yml run --rm migrate`.

`/health` reports process liveness; `/ready` returns HTTP 503 when PostgreSQL is
unavailable and, in production, when Redis is unavailable.

Campaign reports are available in the operator dashboard. CSV exports are
audited and protect spreadsheet cells that begin with formula characters.

See [`BACKUP_RESTORE.md`](BACKUP_RESTORE.md) for backup and restore drills.
Contact and campaign event retention is manual with no automatic expiry.
Operators can delete contacts and campaign event timelines in the dashboard;
matching global suppression remains to block re-import.

Operator access has no signup route. Set `OPERATOR_PASSWORD_HASH` to a hash
produced by `pwdlib`. Set `SECURE_COOKIES=true` behind HTTPS. The login response
returns a CSRF token; send it as `X-CSRF-Token` on state-changing authenticated
requests. The session cookie is HttpOnly and server-side session records expire
after `SESSION_MAX_AGE_SECONDS`.

## Documentation

- [`PRD.md`](PRD.md): product requirements
- [`Brain.md`](Brain.md): purpose, principles, assumptions, decisions
- [`Design.md`](Design.md) and [`Designs.md`](Designs.md): UX principles and screen specifications
- [`Development.md`](Development.md): codebase and engineering sequence
- [`Task.md`](Task.md) and [`Micro Tasks.md`](Micro%20Tasks.md): milestone backlog and small tasks
- [`Testing.md`](Testing.md) and [`tRD.md`](tRD.md): verification and provisional readiness definition
- [`Production Checklist.md`](Production%20Checklist.md): production release gates
- [`Rules.md`](Rules.md): product and engineering rules
- [`Memory.md`](Memory.md): durable project context
- [`PROJECT_PLAN.md`](PROJECT_PLAN.md): requirements and development phases
- [`ARCHITECTURE.md`](ARCHITECTURE.md): component and data architecture
- [`SETUP_GUIDE.md`](SETUP_GUIDE.md): local development setup
- [`LOCAL_DATA_RESET.md`](LOCAL_DATA_RESET.md): destructive reset for local synthetic data
- [`BACKUP_RESTORE.md`](BACKUP_RESTORE.md): local backup and isolated restore drill
- [`WORKFLOW.md`](WORKFLOW.md): operator workflow and safeguards
- [`API_DOCUMENTATION.md`](API_DOCUMENTATION.md): current API and planned endpoints
- [`DEPLOYMENT.md`](DEPLOYMENT.md): production readiness and deployment plan
- [`SES_SETUP.md`](SES_SETUP.md): future SES setup checklist; no AWS resources are configured

## Safety rules

- Import only contacts with a documented lawful basis and permission appropriate to the campaign.
- Require consent source/time and list ownership before a contact can enter an eligible audience.
- Apply unsubscribe and suppression checks immediately before enqueue and before provider submission.
- Process hard bounces and complaints into suppression; pause campaigns when provider thresholds or quota controls are reached.
- Include sender identity and a working unsubscribe method in every marketing message.
- Never attempt spam-filter bypass, evasion, purchased-list delivery, or inbox-placement guarantees.
- Never commit credentials, contact exports, or real message content. Keep provider secrets out of the browser.

## “Ponytail skills” note

The referenced conversation asks to inspect this phrase rather than assume what it means. The installed skill inventory and workspace scan found no skill or project file called “ponytail” or “pony-tail”. The intended skill remains unidentified; no skill-specific workflow was applied.
