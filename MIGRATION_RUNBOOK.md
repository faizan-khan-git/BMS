# BMS database migrations

The current revision is `0011_live_dispatch`. Production Compose runs its migration job with a separate database administrator credential before web and worker startup. An externally managed PostgreSQL deployment can apply the same schema with Alembic and provision a restricted application role separately.

1. Stop dispatch and take a consistent PostgreSQL backup. Verify a restore on an isolated database.
2. Preserve the stable signing keys and current database password. Provision the runtime role credentials described in DEPLOYMENT.md.
3. Run the migration job. Historical long-form revision IDs for migrations 0008 and 0009 are recognized during online upgrades. Existing campaigns and queued messages are assigned to mock delivery to require a fresh review before any live submission.
4. Verify `alembic current`, API readiness, the worker heartbeat and an operator-only rehearsal before enabling SES.

## Recovery

Revision 0011 preserves submission evidence used to prevent duplicate mail. Stop all workers before restoring a pre-upgrade backup into an isolated database. Reconcile newer sends, consent withdrawals, bounces and complaints before resuming. A database restore can otherwise make completed work appear pending again.
