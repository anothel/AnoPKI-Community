# Opt-in renewal retries (design review, #59)

The default build and requests without an Idempotency-Key use the existing renewal path. That path does not promise retry deduplication. The experimental renewal59 build requires API key authentication and an already verified SQLite or PostgreSQL ledger. It does not install schema changes. Do not deploy this build or apply the proposed migration as part of PR review.

## Retry contract

Use one opaque key per logical request. The server accepts a single value of 16 to 128 visible ASCII bytes excluding commas. The scope comprises the authenticated credential, operation and key. The request fingerprint binds the certificate ID, exact CSR text and requested expiry instant in UTC. Authorization and policy are checked on every request.

A new request returns 201. Within 24 hours the same authorized request can return 200 with the existing enrollment. A different payload under that key conflicts. An expired record or tombstone does not permit reuse. Unknown commit status requires reconciliation against authoritative state before trying another key. Never record credentials or raw retry keys in diagnostics.

## Storage and rollback

The proposed version 3 ledger references enrollments. The enrollment, audit, outbox and ledger must agree after commit or rollback. Losing the ledger would lose retry protection. A memory-only test cannot establish durable retries across restarts.

Before reverting, pause keyed clients and drain in-flight work. Reconcile ambiguous outcomes before accepting legacy submissions. Preserve the ledger, schema history and audit records. An older server can ignore the header, so do not retry keyed requests against it. Verify the rollback binary accepts the retained schema before switching traffic.

## Review gates

Run the untagged and renewal59 Go suites separately. Confirm authorization changes, conflicts, replay after reconnect, rollback visibility and simultaneous requests against a disposable PostgreSQL 16 instance. Validate recovery and retention policy before any production enablement. This proposal does not authorize a schema migration or change the published API.
