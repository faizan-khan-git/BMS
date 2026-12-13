# Production release checklist

## Verify for each deployment

- [ ] Approve the actual sender, list ownership, consent purpose, mailing address and campaign.
- [ ] Provision operator credentials, enroll MFA, protect the stable signing keys, and use the restricted database runtime role.
- [ ] Confirm PostgreSQL recovery from a consistent backup and preserve newer suppressions during recovery.
- [ ] Confirm public HTTPS, database and Redis readiness, migrations and worker heartbeat.
- [ ] Verify regional SES production access, IAM permissions, quotas and the configuration set with its exact trusted SNS topic.
- [ ] Verify the sender's published SPF, DKIM selectors, custom MAIL FROM MX, and DMARC. Inspect a received pilot message for authentication alignment and DKIM coverage of both one-click headers.
- [ ] Set the approved daily, minute and second caps and the operator test address. Run a consented operator-only campaign and verify SES acceptance, signed delivery feedback and global unsubscribe.
- [ ] Verify bounce and complaint processing, the feedback-delay alert and campaign pause with the actual SES configuration.
- [ ] Complete a small opt-in pilot and measure real delivery, complaint and bounce rates before increasing live volume.
- [ ] Scan the exact application and service images that will be deployed and retain the digest, scan date and outstanding findings.

## Worker recovery

A stale mock claim can be retried. A stale live claim is held for provider reconciliation. Replaying an uncertain SES submission can duplicate mail. Campaign timeline cleanup preserves dispatch and feedback evidence.
