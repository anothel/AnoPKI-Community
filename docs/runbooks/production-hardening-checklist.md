# Production Hardening Checklist

Use this before any production-like deployment. `AnoPKI` remains pre-1.0;
this checklist does not make a deployment production-stable by itself.

## Required Settings

- `ANOPKI_ENV=production`
- `ANOPKI_AUTH_MODE=api_key`
- `ANOPKI_API_KEY_PEPPER` set to a long random value.
- `ANOPKI_BOOTSTRAP_API_KEY` empty, and the bootstrap key disabled through the API,
  after durable operator keys exist.
- `ANOPKI_ADDR` explicitly set for the intended listener; the default is loopback.
- `ANOPKI_ACME_BOOTSTRAP_DEFAULTS` empty or `false`; enabled values fail startup.
- `ANOPKI_ACME_HTTP01_BASE_URL` empty; overrides fail production startup.
- `ANOPKI_ACME_NONCE_STORE=sql` for multi-node ACME.
- With ACME: `ANOPKI_ACME_IDENTITY_ID`, `ANOPKI_ACME_ISSUER_ID` and
  `ANOPKI_ACME_PROFILE_ID` set, and the profile lists only names that ACME
  clients may have.
- `ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES` empty, or only the networks of the
  servers that request certificates.

## Access And Secrets

- At least two active operator API keys held by separate trusted operators.
- Break-glass API keys have short `expires_at` and incident-scoped actor names.
- No API key tokens, peppers, webhook secrets, DB passwords, private keys, or
  production certificates in git, logs, release artifacts, or backups without
  encryption.
- Webhook endpoints use HTTPS and strong secrets.
- Reverse proxy forwards only trusted client IP headers listed in
  `ANOPKI_TRUSTED_PROXIES`.

## Storage And Keys

- PostgreSQL used for shared production state.
- Database backups encrypted and restore-tested.
- Issuer and OCSP local file keys are absent, or
  `ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION=true` is a recorded decision and the steps in
  [file keys in production](production-deployment.md#file-keys-in-production)
  are done.
- File-key paths excluded from audit metadata, SIEM export, and support bundles.

## Verification

- `GET /readyz` passes after migration.
- `GET /version` reports expected release metadata.
- `GET /audit-events/integrity` reports `valid=true` before backup, release, and retention work.
- `python scripts/security-baseline-scan.py` passes before release.
- `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-local.ps1`
  passes on the release candidate host or equivalent CI evidence exists.
- Restore drill evidence names DB backup, key backup, service version, and
  verification timestamp.

## Open Gaps To Accept

- File-provider signing is isolated and rejected in production by default, but no real non-exportable HSM/KMS/PKCS#11 provider is implemented.
- The local Audit hash chain is implemented, but independent external anchoring and SIEM export remain deployment-specific gaps.
- DNS-01 and EAB are deferred until real integrations exist.
- Deploy adapters and post-deployment synthetic checks wait for selected targets.
