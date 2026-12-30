# Changelog

All notable changes to this project will be recorded here.

The project is pre-1.0 and was reopened for stabilization on 2026-11-15.
Published release status and exact signing/publication evidence are maintained
in [release evidence](docs/reference/release-evidence.md#publication-history).

## Unreleased — after alpha.1

- Standard ACME clients such as Certbot and lego can now get certificates in
  production mode. `ANOPKI_ACME_IDENTITY_ID`, `ANOPKI_ACME_ISSUER_ID` and
  `ANOPKI_ACME_PROFILE_ID` select the records for ACME orders.
- Production mode no longer lets an ACME client choose the identity, issuer or
  profile, and refuses ACME names that the profile does not list.
- ACME orders now refuse wildcard and malformed DNS names. HTTP-01 proves control
  of one host, so it cannot authorize a wildcard certificate.
- Added `ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES`, which lets HTTP-01 reach
  the listed private networks. Private addresses are still refused by default.
- The service now refuses a database that a newer version has migrated.
- Added the [Linux single-server runbook](docs/runbooks/linux-single-server.md) for
  installation, issuance, renewal, revocation, backup, restore, upgrade and
  rollback with PostgreSQL 16.
- Corrected the bootstrap key guide. Removing `ANOPKI_BOOTSTRAP_API_KEY` from the
  settings does not disable the key; disable it through the API.
- Corrected `profile_id` in the OpenAPI spec. The spec said
  `certificate_profile_id`, which the API rejects.
- Added `ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION`, an explicit opt-in that lets
  issuers and OCSP responders use key files when `ANOPKI_ENV=production`. File
  keys are still refused by default. See
  [file keys in production](docs/runbooks/production-deployment.md#file-keys-in-production).
- Production mode now also refuses a file key when an OCSP responder is rotated.
- Fixed `POST /ocsp` returning `invalid request` for certificates issued by an
  intermediate CA. The issuer name hash used the parent CA's name.
- Verified 2026-12-30 at code revision
  `57dd1443777a92aa8042d25564d7a6a65f4a34b7` (main at verification): includes
  merged #72–#81, including PKI-29 #75–#79 (SBOM version, build-number
  separation, audit evidence, version tests, and canonical version validation
  #79), docs alignment (#80), and docs refresh (#81).
  [Main CI run 52617401893](https://github.com/anothel/AnoPKI-Community/actions/runs/52617401893)
  succeeded; the preceding #80 main CI run 52605540389 and #79 main CI run
  52596505541 also succeeded.
- Phase 5: real lego and Certbot single-name issuance (PRs #24/#25), two-name
  issuance (#26), Certbot forced renewal (#27), and lego renewal (#28).
  See [client compatibility](docs/acme-client-compatibility.md) for precise
  modes, environments and limitations. Issue #21 closed for those HTTP-01
  scenarios. PKI-27 tracks elapsed-time renewal and fresh-order authorization.
- Scoped RFC revocation (#32), following the historical contract-gap evidence
  (#30): issuing-account and matching-certificate-key requests, optional numeric
  reasons, and signed CRL/OCSP evidence. See [revocation](docs/acme-revocation.md).
  Cross-account identifier authority remains deferred under Issue #31.
- Audit CI diagnostics (#33). Issues #29 (audit hash-chain intermittency) and #5
  (PostgreSQL intermittency) closed as completed on 2026-12-05 after 10/10
  repeated trials passed; the cause remained unreproduced and residual risk is
  recorded.

## Published evaluation-only alpha.1 — 2026-11-15

- Published Community/OpenSSL prerelease, without production-readiness or stable
  compatibility guarantees. Subsequent Phase 5 work above is not in this release.
- Restored the remote annotated tag object before verification and advanced
  `VERSION` to `0.1.0-alpha.1` (PR #18), preserving all signing/approval gates.

## Historical alpha.0 publication failure — 2026-11-15

- The GitHub-verified SSH-signed alpha.0 tag's artifact build passed, but
  publication failed before asset signing when checkout replaced the local
  annotated tag ref with its peeled commit. No alpha.0 Release was published;
  its signed tag is preserved unchanged. Alpha.1 rolled forward from this failure.

## Alpha readiness — 2026-11-15

### Changed

- Stabilized CI, PostgreSQL lease/test behavior, portable scripts, analysis
  checks and dependency pins (PR #2).
- Defaulted local development to `127.0.0.1:8080` and rejected ACME smoke
  overrides in production (PR #3).
- Extracted HTTP DTOs, ACME HTTP-01 verifier/SSRF checks and memory-store
  helpers into cohesive files without contract changes (PRs #6, #8 and #11).
- Retained redacted PostgreSQL failover evidence on failure (PR #9). The
  historical intermittent failure remains unclassified.
- Tightened the alpha release workflow platform, signed-tag verification
  and prerelease publishing (issue #12).

## Historical engineering baseline (`0.1.0-alpha.0`, previously not published)

### Added

- Exact-commit PostgreSQL multi-node failover and traffic-shift evidence using independent database connections for issuance, CRL and Outbox lease takeover, stale-node CAS rejection, contiguous CRL numbering, idempotent issuance finalization and exactly-once Outbox completion.
- Exact-commit generic authorization boundary evidence covering authentication/scope ordering, public-route exclusion, bounded timeout, fail-closed outcomes, canonical-route redaction, decision Audit correlation, focused race execution and strict release artifact validation.
- Generic authorization decision audit correlation for successful and failed protected requests, with bounded decision/reason/revision references, stable evaluator status, fail-closed timeout/error evidence, and no default Community claim when no authorizer is configured.
- A tamper-evident `sha256-v1` Audit chain with monotonic sequence, legacy migration backfill, Memory/SQLite/PostgreSQL verification, fail-closed append and retention, prune checkpoints, integrity API, and recovery-state evidence.
- An exact-commit Audit integrity evidence runner and release artifact covering canonical hashing, legacy backfill, Memory/SQLite/PostgreSQL parity, row/checkpoint tampering, full-prune protection, integrity API reporting, retention checkpoints and strict redaction.
- Multi-node single-writer reliability evidence for certificate issuance, CRL generation and Outbox dispatch, including CRL claim compare-and-swap semantics, contiguous numbering, active lease protection, exact-commit CI/release artifacts and strict redaction.
- A PostgreSQL 16 backup/restore and migration-rollback evidence runner using isolated databases, real Go migrations, custom-format `pg_dump`/`pg_restore`, source-damage detection, exact state digests, CI/release artifact binding, and strict secret/DSN exclusion.
- An atomic certificate-profile intermediate issuer rollover and rollback contract with same-root validation, stale-transition rejection, overlap preservation, audit/outbox evidence, and an exact-commit verification runner.
- A fail-closed audit-repair and dead-letter replay drill that proves current signing/policy evidence reconstruction, idempotent repair, scoped replay, preserved attempt history, recovered delivery completion, redaction and exact-commit release binding.
- A fail-closed CRL/OCSP outage-and-recovery drill covering lifecycle atomicity, public 502 mapping, no phantom CRL publication, no success audit during failure, recovery numbering, completed signing evidence, CI artifact upload, and strict release archive validation.
- Stable allow/reject/unknown policy-decision audit metadata with redacted validation-evidence references for enrollment creation, replacement enrollment, certificate issuance, failure auditing, retry, and legacy audit repair.
- A deterministic fail-closed SQLite backup/restore drill with strict redacted evidence, CI artifact upload, release archive validation, and regression tests for dirty migrations, lost CRL state and private-key material.
- ECDSA P-256 signing regression coverage for certificate issuance, CRL generation, and OCSP responses, plus non-interactive encrypted-PEM rejection at all three Community FileKeyProvider operation boundaries.
- A fail-closed Community Go release verification runner that requires Go 1.25.11 or newer, pins race/static-analysis/security tool versions, emits redacted JSON/Markdown/log evidence, and is consumed by local verification, CI, and release artifacts.
- Strict Go parsing of `anopki-core backend info`, additive `/version` backend
  and KeyProvider policy metadata, and release artifacts that bind the exact
  Community/OpenSSL profile to backend capabilities without exposing key refs.
- ADR 0007 deliberately scoped hybrid signing boundary and Community/OpenSSL certificate-issuance, CRL-signing, and OCSP-response-signing `FileKeyProvider` vertical slices.
- Adapter-private file-provider tests and a source-boundary validator covering certificate/CRL/OCSP direct key loading, production rejection, algorithm/binding failures, and no fallback.
- A generic single-provider resolver plus a test-only software-token provider contract covering one-time acquisition, non-exportable policy shape, provider failure propagation, evidence mismatch rejection, and `fallback_used=false`.
- Private redacted C++ signing-result sidecar correlation for certificate, CRL,
  and OCSP operations, including durable certificate issuance-attempt evidence
  and explicit legacy-unproven audit semantics.
- Backend identity, capability, readiness, stable error, and explicit product-profile metadata with `anopki-core backend info`.
- CI workflow for docs validation, service contract parity, secret baseline
  scan, Go service tests/build, PostgreSQL migration integration, and C++
  CMake/CTest.
- MPL-2.0 license file and docs-as-code validation.
- Release readiness, security, contribution, architecture, policy, operation,
  runbook, compliance, and ACME conformance documentation.
- Lifecycle service foundations for identity, issuer, certificate profile,
  enrollment, issuance, revocation, suspension, renewal, reissue, audit,
  outbox, webhook delivery, CRL, OCSP, and ACME adapter flows.
- Issued-certificate DER golden coverage for SAN, KU, EKU, Basic Constraints,
  AIA, CRL Distribution Points, SKI, and AKI.
- Profile algorithm policy for CSR public key algorithm, minimum key size, and
  selected signing algorithm.
- Release evidence manifest for artifact, SBOM, signing, scan, and
  compatibility decisions, validated in CI.
- Tagged release workflow for Linux amd64 service/core archives, checksums,
  CycloneDX SBOM, and cosign signatures.
- Documentation index and documentation governance rules that separate maintained
  public repository docs from internal or GPT project source material.
- Crypto backend strategy and ADR 0006 recording AnoCrypto as the intended
  backend direction while OpenSSL-backed core operations remain the current
  implementation.
- Release evidence fields for recording the active crypto backend and the
  intended AnoCrypto migration direction per release candidate.
- Docs validator guard for previous-name identifiers outside migration,
  compatibility, or historical documentation contexts.
- Backend-neutral crypto parity fixtures and OpenSSL parity reporting for CSR,
  issuance, CRL, and OCSP operations.
- Draft local release evidence for the `v0.1.0-alpha.0` candidate.
- Physically separated backend-neutral core dispatch from the Community OpenSSL adapter while preserving all existing CLI and golden contracts.

### Changed

- The optional generic request authorizer now has a bounded two-second default deadline with fail-closed timeout semantics, and `GET /debug/vars` requires operator scope in API-key mode.
- Release-evidence validation now pins the canonical audit-replay minimum-Go tuple spelling and includes a regression test for formatting drift.
- The full C++ repository now builds cleanly with `-Wall -Wextra -Wpedantic -Werror`; the OpenSSL parity harness no longer emits range-loop temporary-binding or unused-helper warnings.
- `src/backends/openssl/issue.cpp`, `src/backends/openssl/crl.cpp`, and `src/backends/openssl/ocsp.cpp` no longer open or parse signing private-key files directly; each resolves one adapter-private provider and signs through the returned handle without changing the Core CLI JSON contract.
- Go `keyref.Provider.CheckReady` remains readiness preflight and is not described as actual cryptographic signing evidence.
- Runtime FileKeyProvider operation wrappers now pass through one provider-neutral resolver that rejects provider/operation evidence drift and any fallback claim.
- Lifecycle signing audits now use completed C++ `core_signing` evidence rather
  than presenting `CheckReady` or key-reference classification as signing proof.
- Roadmap is future-only; completed work belongs in reference docs, runbooks,
  or this changelog.
- Public docs are curated around the AnoPKI name, `ANOPKI_*` environment
  variables, `anopki-service`, `anopki-core`, `X-AnoPKI-*`, and `MPL-2.0`
  license wording.
- Root README now delegates the detailed documentation map to `docs/INDEX.md`
  to reduce duplicate documentation drift.
- Version metadata accepts SemVer prerelease identifiers while CMake uses the
  numeric `0.1.0` project version and binaries report `0.1.0-alpha.0`.
- `anopki_core` no longer links OpenSSL directly; `anopki_openssl_adapter` owns OpenSSL operations and dependency diagnostics.

### Known Gaps

- Certbot live smoke remains environment-gated on Linux or elevated Windows.
- Local ZIP baseline verification does not close Go service tests/builds when
  the host Go toolchain is older than the repository requirement and cannot
  download the requested toolchain.
- No tag, GitHub Release, package publication, or production-readiness claim
  exists for this baseline.
- HSM/KMS/PKCS#11, external Audit anchor/SIEM integration, EAB, DNS-01, PQC,
  and infrastructure failover are `DEFERRED / NOT_SELECTED`.
