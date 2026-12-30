# Release Evidence

This reference owns publication history and release evidence requirements.
Community/OpenSSL remains evaluation-only, without a stable compatibility or
production-readiness guarantee.

## Publication history

Verified against GitHub; each row records its own verification date:

| Record | Outcome and evidence |
| --- | --- |
| 2026-07-24 alpha.0 engineering closeout | Historical freeze and local non-publication snapshot: [unaltered closeout record](release-candidate-v0.1.0-alpha.0.md). It predates the November tags and reopening. |
| 2026-11-15 signed `v0.1.0-alpha.0` attempt | Artifact build passed, but [run 43684702714](https://github.com/anothel/AnoPKI-Community/actions/runs/43684702714) failed before signing/publication because checkout replaced the local annotated tag ref with its peeled commit. No alpha.0 GitHub Release was published. Preserve the original signed tag. |
| 2026-11-15 published `v0.1.0-alpha.1` | [GitHub prerelease](https://github.com/anothel/AnoPKI-Community/releases/tag/v0.1.0-alpha.1), published at 07:07:34 UTC, `draft=false`, `prerelease=true`. GitHub-verified signed tag object `f49876ec648b4f0e4ed40d7a8a007b54b32e14a5` peels to `c79fce62ef23bb815a6574e3f8b91c5781ec0273`. [Release run 43687865353](https://github.com/anothel/AnoPKI-Community/actions/runs/43687865353) passed tag, main-ancestry, signing and signature-identity gates. |
| Subsequent mainline development | Phase 5 evidence through [PR #32](https://github.com/anothel/AnoPKI-Community/pull/32) is development after alpha.1, not a change to its signed artifacts. [Main CI 44201929495](https://github.com/anothel/AnoPKI-Community/actions/runs/44201929495) passed at `28cd7b9a4e02848d9dc37266536f996b361696b1`. [PR #33](https://github.com/anothel/AnoPKI-Community/pull/33) subsequently added audit CI diagnostics; it does not establish remediation of #29. |
| Subsequent verified history | Verified 2026-12-30 at revision `e63e1cbcacc6f0586200d9c6d6bf030130f7439c`: includes merged PRs [#72](https://github.com/anothel/AnoPKI-Community/pull/72)–[#79](https://github.com/anothel/AnoPKI-Community/pull/79), including PKI-29 #75–#79 (SBOM version, build-number separation, audit evidence, version tests, and canonical version validation #79). [Main CI 52596505541](https://github.com/anothel/AnoPKI-Community/actions/runs/52596505541) succeeded. |
| Verified history after docs alignment | Verified 2026-12-30 at revision `475d711d8b97d7dde1aae5433bccbb6cfa8ee559`: includes merged docs alignment [PR #80](https://github.com/anothel/AnoPKI-Community/pull/80). [Main CI 52605540389](https://github.com/anothel/AnoPKI-Community/actions/runs/52605540389) succeeded. |
| Verified history after docs refresh | Verified 2026-12-30 at revision `57dd1443777a92aa8042d25564d7a6a65f4a34b7` (main at verification): includes merged docs refresh [PR #81](https://github.com/anothel/AnoPKI-Community/pull/81) on top of docs alignment PR #80. [Main CI 52617401893](https://github.com/anothel/AnoPKI-Community/actions/runs/52617401893) succeeded. These rows record dated verification points, not a moving `main` claim. |

Alpha.1 has 65 nonempty assets: 16 original artifacts, their 16 signatures,
16 certificates and 16 Sigstore bundles, plus `SIGNING-STATUS.txt`. These
include Linux amd64 service/core archives, checksums, SBOM, profile metadata
and verification evidence. The published release notes retain the then-current
recovery changelog; read the actual publication state above alongside that
historical text. Do not rewrite signed tags, published assets or release notes.
[Issue #12](https://github.com/anothel/AnoPKI-Community/issues/12) records the
completed Phase 4 go/no-go and publication evidence.

Current ACME scenario evidence and limits are maintained in
[client compatibility](../acme-client-compatibility.md) and
[revocation](../acme-revocation.md), not inferred from alpha.1 publication.
Remaining interoperability and unresolved incidents are tracked in the
[future-only roadmap](../ROADMAP.md). Passing runs do not close those incidents.

## Tool Decisions

| Area | Selected tool | Evidence hook |
| --- | --- | --- |
| Go baseline | Maintained floor Go 1.25.11; CI lanes Go 1.25.12 and Go 1.26.12 | `verify-go-release.py --profile baseline` in the CI matrix. |
| Go staticcheck | `staticcheck` 2026.1 | `verify-go-release.py --profile analysis` in CI. |
| Go security scan | `gosec` v2.25.0 | `verify-go-release.py --profile analysis` in CI. |
| Go race detector | `go test -race ./...` | `verify-go-release.py --profile analysis` in CI. |
| Go dependency vulnerability scan | `govulncheck` v1.1.4 | `verify-go-release.py --profile analysis` in CI. |
| PostgreSQL | PostgreSQL 16 integration and recovery | CI `postgres-integration` records client/server versions; `postgres-recovery-drill` proves migration rollback and `pg_dump`/`pg_restore` recovery. |
| Audit integrity | Focused Memory, SQLite, PostgreSQL, migration and HTTP regressions | CI `audit-integrity-drill` and release artifact `anopki-audit-integrity-verification.tar.gz`. |
| Authorization boundary | Focused authentication, scope, timeout, redaction, Audit correlation and race regressions | CI `authorization-boundary-drill` and release artifact `anopki-authorization-boundary-verification.tar.gz`. |
| C++ parser fuzz/sanitizer smoke | Clang/libFuzzer with AddressSanitizer | CI `cpp-fuzz-smoke` job builds CSR, OCSP, and CRL parser targets and runs each for at most 20 seconds. |
| Community boundary | `scripts/validate-community-boundary.py` | CI `community-boundary` job. |
| Secret baseline | `scripts/security-baseline-scan.py` | CI `secret-baseline` job and the README [Quick start](../../README.md#quick-start)/[Check the service](../../README.md#check-the-service) steps. |
| SBOM | `syft` CycloneDX JSON | Release workflow writes `dist/anopki.sbom.cdx.json`. |
| Artifact signing | `cosign` keyless signing | Tag-only publish job signs checksums, SBOM, and archives; manual dry-runs record signing as skipped. |

## Release Artifacts

Pre-1.0 releases distribute archives, not installers or container images:

- source archive from the signed tag,
- `anopki-service` binary archive,
- `anopki-core` CLI binary archive,
- `anopki-go-verification.tar.gz` containing full-profile JSON, Markdown and redacted logs,
- `anopki-audit-integrity-verification.tar.gz` containing exact Memory, SQLite, PostgreSQL, migration, API, tamper, checkpoint and retention evidence,
- `anopki-authorization-boundary-verification.tar.gz` containing exact authentication/scope ordering, timeout, redaction, Audit correlation and focused race evidence,
- `anopki-postgres-recovery-verification.tar.gz` containing PostgreSQL 16 backup/restore and migration-rollback evidence,
- `anopki-multi-node-verification.tar.gz` containing issuance, CRL and Outbox single-writer evidence,
- `anopki-postgres-multi-node-failover-verification.tar.gz` containing PostgreSQL lease-expiry takeover, stale-node CAS rejection and traffic-shift evidence,
- `anopki-backend-info.json` from the built Core artifact,
- `anopki-release-metadata.json` binding version/commit, product profile,
  backend evidence, and Community KeyProvider policy,
- `SHA256SUMS`,
- CycloneDX SBOM JSON,
- cosign signatures and transparency-log references for archives, checksums,
  and SBOM.

The manually dispatched release workflow runs with read-only repository
permissions. It builds Linux amd64 service/core archives with the repository
version in their filenames, runs the supported-Go full evidence wrapper, records `anopki-core backend info`, generates
`anopki-release-metadata.json`, writes checksums for archives and both profile
metadata files, validates their exact schema and cross-file consistency,
generates a CycloneDX SBOM with `syft` while uncompressed release binaries are
present, rejects empty SBOMs and missing shipped Go dependencies, records signing
as skipped, and uploads
the `dist/` directory only to the workflow run.

Publishing is a separate job limited to a matching `v*` tag push. It requires
a signed annotated tag whose peeled commit is in the fetched `main` history,
and the `release` GitHub environment before receiving
`contents: write` and OIDC permissions. The `release` environment currently has
no protection rules or required reviewers; configuring environment protection
and required reviewers is an explicit prerequisite before publishing. A signed tag pointing to a
never-merged branch or an unreachable commit cannot publish. The tag-only job signs each archive,
checksum file and JSON manifest with `cosign` keyless signing, retaining `.sig`,
`.pem` and Sigstore bundle `.sigstore.json` evidence. Before GitHub Release
creation or upload, it verifies every bundle against the exact repository release
workflow/tag identity and the GitHub Actions OIDC issuer. A missing bundle, an
invalid signature or a signer-identity mismatch stops publication. The publish
step creates a new verified-tag GitHub Release only; if a release for that tag
already exists, GitHub CLI creation fails rather than overwriting signed assets
or mutating existing release metadata. A partial or failed publication requires
manual investigation, never automatic replacement. Dry-runs remain unsigned
and do not execute the tag-only job. Live signing is not proven by successful
dry-runs.

Container images, OS packages, and Helm charts stay out until a deployment
target is selected.

## Compatibility Matrix

Each release candidate records this matrix in release notes:

| Area | Required evidence |
| --- | --- |
| OS | GitHub Actions Ubuntu result plus any Windows local verification used for release. |
| Go | `go version` from CI and release host; The maintained floor is Go 1.25.11; CI pins Go 1.25.12 and Go 1.26.12 and uploads runner evidence. |
| OpenSSL | CMake configure output or package version used by C++ build. |
| SQLite | Go test result for memory/SQLite stores. |
| PostgreSQL | PostgreSQL integration and recovery-drill result plus DSN major version. |
| lego | ACME smoke result when ACME behavior changed. |
| certbot | Linux or elevated Windows smoke result when environment exists; WSL certbot evidence is recorded in the ACME client compatibility matrix. |

## Release Candidate Compatibility Evidence Template

Copy this table into release notes for each release candidate and replace
`pending` with the command output, CI URL, artifact URL, or explicit skip reason.

| Area | Command or source | Result | Evidence pointer |
| --- | --- | --- | --- |
| OS | GitHub Actions Ubuntu job plus any Windows local verification | pending | pending |
| Go | `go version` from CI and release host | pending | pending |
| OpenSSL | CMake configure output or package version | pending | pending |
| SQLite | Local or CI Go test result covering SQLite store | pending | pending |
| PostgreSQL | PostgreSQL integration, recovery drill and DSN major version | pending | pending |
| lego | ACME smoke command/output when ACME behavior changed | pending | pending |
| certbot | WSL/Linux/elevated Windows smoke command/output when ACME behavior changed | pending | pending |



## SQLite Recovery Evidence Runner

`scripts/verify-recovery-drill.py` creates a deterministic current-schema SQLite
database, backs it up, damages the live copy, restores from the backup and
verifies both migration versions, foreign keys, active issuer/responder key
references, CRL artifacts, signed issuance evidence, Audit rows, the `sha256-v1`
latest/checkpoint state, outbox/job attempts and webhook delivery state. Evidence is written as strict redacted JSON
and Markdown and is packaged as `anopki-recovery-verification.tar.gz`. Release
validation requires `result=passed` and the exact same Community commit as
`anopki-release-metadata.json`. Database files and raw sensitive values are not
packaged.

## PostgreSQL Recovery Evidence Runner

`scripts/verify-postgres-recovery-drill.py` requires Go 1.25.11+, PostgreSQL 16,
`psql`, `pg_dump`, and `pg_restore`. It creates isolated source and restore
databases, applies the real Go migration path, proves failed migration
transactions roll back without dirty rows or probe tables, rejects an explicit
dirty migration, seeds representative issuer/responder, signing, CRL, Audit
rows plus the `sha256-v1` latest/checkpoint state, outbox and webhook state,
takes a custom-format backup, damages the source, and
restores into a fresh database. Strict JSON, Markdown and one redacted test log
are packaged as `anopki-postgres-recovery-verification.tar.gz`. Release
validation requires PostgreSQL major 16, exact commit binding, matching before
and after state digests, expected table counts, and no DSN, raw key reference,
secret, database dump, or private-key material in evidence.

## CRL And OCSP Outage Evidence Runner

`scripts/verify-status-outage-drill.py` runs exact lifecycle and HTTP regression
tests for CRL and OCSP signer outages. The drill proves that failures map to
fail-closed service errors, no phantom CRL publication or success audit is
written, recovery preserves CRL numbering, and recovered responses carry the
normal completed signing-evidence contract. Evidence is strict redacted JSON,
Markdown and one test log, packaged as
`anopki-status-outage-verification.tar.gz`. Release validation requires all four
tests and eight named checks to pass on the exact same Community commit as
`anopki-release-metadata.json`. Raw key references, private-key material and
credentials are prohibited.

## Audit Repair And Dead-Letter Replay Evidence Runner

`scripts/verify-audit-replay-drill.py` runs exact lifecycle and HTTP regressions for issuance-audit repair and operator-scoped dead-letter replay. It proves current signing and policy evidence reconstruction, idempotent repair, preserved prior job/webhook history, unrelated-message isolation, recovered delivery completion, redaction, and exact-commit binding. Evidence is packaged as `anopki-audit-replay-verification.tar.gz`; raw key references, payload bodies, endpoint secrets, credentials and private-key material are prohibited.

## Audit Hash-Chain Integrity Evidence Runner

`scripts/verify-audit-integrity-drill.py` runs the exact Audit hash-chain
regressions for canonical hashing, Memory/SQLite append and prune parity,
legacy migration backfill before the unique sequence index, row and checkpoint
tamper detection, full-prune checkpoint protection, integrity API reporting,
and retention checkpoints. Release and CI runs require the focused PostgreSQL
repository parity subtest in addition to the local Memory/SQLite/API set.
Evidence schema 2 contains only allowlisted JSON and Markdown reports, packaged as
`anopki-audit-integrity-verification.tar.gz`. Release validation rejects skipped
PostgreSQL evidence, failed or missing tests, command drift, unknown fields,
extra archive members, commit mismatch, DSNs, database credentials, raw key
references, and private-key material. Schema 1 validation remains available for
existing release evidence; schema 2 records process exit codes, required test
outcomes, and complete package execution without retaining arbitrary output.

CI validates both reports before uploading them after success or failure. A
report with a running stage indicates interrupted execution; setup errors and
nonzero exits are distinct from missing tests and incomplete package results.
Sensitivity checks reject recognized sensitive output, while the strict report
projection excludes all arbitrary output, command prefixes and exception text.
Failures before the runner starts remain identified by Actions step outcomes.
Issue #29 closed as completed on 2026-12-05 after 10/10 repeated trials
passed; the cause remained unreproduced, so passing repeat runs do not prove
a root-cause fix and residual risk remains.

## Generic Authorization Boundary Evidence Runner

`scripts/verify-authorization-boundary.py` runs the exact protected-route
regressions for authentication-before-policy ordering, legacy scope enforcement,
public-route exclusion, canonical route patterns, request-secret redaction,
bounded timeout and cancellation, fail-closed outcomes, concurrent decision
isolation, operator-only debug metrics, successful and failed Audit correlation,
invalid-reference omission, and no evidence claim when the optional authorizer is
absent. Baseline and focused race executions are bound to one exact Community
commit. Evidence is strict JSON, Markdown and two redacted logs, packaged as
`anopki-authorization-boundary-verification.tar.gz`. Release validation rejects
missing or skipped tests, command drift, unknown fields, extra members, commit
mismatch, credentials, request payload values, raw evaluator errors and private-key
material.

## Intermediate Issuer Rollover Evidence Runner

`scripts/verify-issuer-rollover-drill.py` runs the exact lifecycle regressions for
certificate-profile intermediate issuer rollover and rollback. It proves that
both issuers are active intermediates under the same active trust anchor, the
profile switch is conditional and atomic, stale retries do not duplicate audit
or outbox events, existing certificates remain bound to the previous issuer,
old-issuer CRL publication continues during overlap, and explicit rollback
restores the previous issuer. Evidence is packaged as
`anopki-issuer-rollover-verification.tar.gz` and excludes raw key references,
certificate/CSR payloads, credentials, and private-key material.


## Multi-Node Reliability Evidence Runner

`scripts/verify-multi-node-reliability.py` executes focused MemoryStore/lifecycle
regressions that model two service or worker nodes sharing one repository. It
proves certificate issuance uses one active signing claim, CRL publication uses
one leased claim with contiguous numbering, and a second Outbox dispatcher does
not steal an active delivery lease. It also pins compare-and-swap rejection for
stale claims, exact-once handler execution in the tested lease window, no
automatic provider/backend fallback, and sensitive-evidence exclusion. Evidence
is packaged as `anopki-multi-node-verification.tar.gz` and must match the exact
Community release commit. This remains the fast in-memory contract guard.

## PostgreSQL Multi-Node Failover Evidence Runner

`scripts/verify-postgres-multi-node-failover.py` opens two independent PostgreSQL
connections to one current-schema database and executes focused lifecycle
integration tests. It proves that active issuance, CRL and Outbox leases cannot be
stolen; expired leases can be taken over by another node; stale-node completion is
rejected by compare-and-swap; issuance finalization is reused without re-signing;
CRL numbering remains contiguous; and an expired Outbox lease traffic-shifts to one
handler with one durable job attempt. Evidence is strict JSON, Markdown and one
redacted log packaged as `anopki-postgres-multi-node-failover-verification.tar.gz`.
The runner requires an exact commit, Go 1.25.11 or newer and
`ANOPKI_POSTGRES_FAILOVER_DSN`; release validation rejects missing, failed or skipped
tests, unknown fields, extra archive members, commit mismatch, DSNs, credentials,
raw key references and private-key material. Managed-primary failover, network
partition and load-balancer behavior remain deployment-target evidence.

## Supported-Go Evidence Runner

`scripts/verify-go-release.py` is the maintained Community entry point for Go
release evidence. It sets `GOTOOLCHAIN=local`, requires Go 1.25.11 or newer,
keeps build and module caches under `.tmp`, stops at the first failed command,
binds the evidence to the exact 40-character Community commit when available,
and writes `go-verification.json`, `go-verification.md`, and redacted command
logs. Only Go version, OS, architecture and CGO state are retained from `go env`;
proxy configuration, credentials and secret-valued environment variables are not evidence fields.

Profiles are explicit:

- `baseline`: `go test ./...`, `go vet ./...`, and a trimmed service build.
- `analysis`: `go test -race ./...`, Staticcheck 2026.1, gosec v2.25.0,
  and govulncheck v1.1.4.
- `full`: baseline followed by analysis.

CI runs the baseline profile on Go 1.25.12 and Go 1.26.12. Analysis and release
builds use [Go 1.26.12](https://go.dev/doc/devel/release#go1.26.12), released on
2026-12-08 with standard-library security fixes. The release workflow packages
passing full-profile output as `anopki-go-verification.tar.gz`. The artifact
validator rejects missing, failed, incomplete, or unchecksummed Go evidence.
An unsupported local toolchain blocks verification.

Go 1.25.12 remains in CI for legacy compatibility. It predates later Go 1.25
security fixes, and the Go 1.25 series is outside upstream security support.
Use the patched toolchain for security-qualified builds and evidence.
See the [Go 1.25 release history](https://go.dev/doc/devel/release#go1.25.0) and
[Go release policy](https://go.dev/doc/devel/release#policy).

## Local ZIP Baseline Evidence - 2026-07-06

This evidence was gathered from the uploaded `AnoPKI.zip` source tree in a Linux sandbox. The ZIP did not include `.git`, so `git status --short` and `git diff --check` could not prove repository baseline cleanliness. Re-run those commands in the real repository before tagging.

Environment observed locally:

| Tool | Observed value | Release impact |
| --- | --- | --- |
| Python | 3.13.5 | Docs and script validators ran locally. |
| Go | 1.23.2 | Too old for this repository; `go.mod` requires Go 1.25.0 or newer and CI is pinned to Go 1.25.12. |
| CMake | 3.31.6 | Core configure/build ran locally. |
| C++ compiler | G++ 14.2.0 | Debug core build and CTest ran locally. |
| Fuzz compiler | Clang++ 17.0.0 from the local Swift toolchain | Fuzz build ran; default sanitizer execution needs CI confirmation. |
| OpenSSL | 3.5.5 | Active local crypto backend evidence for this baseline. |

Local command results:

| Command | Result | Notes |
| --- | --- | --- |
| `python scripts/validate-docs.py` | Pass | `docs ok`. |
| `python scripts/test_validate_docs.py` | Pass | `docs validator tests ok`. |
| `python scripts/validate-service-contracts.py` | Pass | `service contracts ok`. |
| `python scripts/validate-core-cli-contracts.py` | Pass | `core CLI contracts ok`. |
| `python scripts/validate-release-evidence.py` | Pass | `release evidence ok`. |
| `python scripts/security-baseline-scan.py` | Pass | `secret baseline scan ok`. |
| `python scripts/test_validate_service_contracts.py` | Pass | `service contract validator tests ok`. |
| `python scripts/test_validate_core_cli_contracts.py` | Pass | `core CLI contract validator tests ok`. |
| `python scripts/test_validate_release_evidence.py` | Pass | `release evidence validator tests ok`. |
| `python scripts/test_security_baseline_scan.py` | Pass | `security baseline scan tests ok`. |
| `python scripts/test_validate_version_metadata.py` | Pass | `version metadata tests ok`. |
| `python scripts/validate-version-metadata.py` | Pass | `version metadata ok`. |
| `python scripts/test_validate_release_artifacts.py` | Pass | `release artifact tests ok`. |
| `python scripts/test_webhook_receiver_verification.py` | Pass | `webhook receiver verification tests passed: 10`. |
| `python scripts/test_verify_local.py` | Blocked locally | PowerShell executable was not available in the sandbox. |
| `go test ./...` | Blocked locally | Host Go was 1.23.2; toolchain download for Go 1.25.0 failed because network access was unavailable. |
| `go build ./cmd/anopki-service` | Blocked locally | Same Go toolchain blocker as `go test ./...`. |
| `cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug` | Pass | Found OpenSSL Crypto 3.5.5. |
| `cmake --build build --config Debug` | Pass | Built `anopki_core`, `anopki-core`, and core tests. |
| `ctest --test-dir build -C Debug --output-on-failure` | Pass | 5/5 tests passed. |
| `cmake -S . -B build-fuzz -DANOPKI_ENABLE_FUZZING=ON -DCMAKE_CXX_COMPILER=clang++` | Pass | Found OpenSSL Crypto 3.5.5. |
| `cmake --build build-fuzz --target anopki_core_csr_fuzz anopki_core_ocsp_fuzz anopki_core_crl_fuzz` | Pass | Local linker printed `.eh_frame` warnings but returned success. |
| `./build-fuzz/anopki_core_csr_fuzz -runs=1` | Blocked in default local sanitizer run | The local Swift Clang AddressSanitizer runtime crashed before useful project evidence was produced. Re-run in CI. |
| `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./build-fuzz/anopki_core_csr_fuzz -runs=1` | Pass locally | 2 runs completed. |
| `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./build-fuzz/anopki_core_ocsp_fuzz -runs=1` | Pass locally | 2 runs completed. |
| `ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 ./build-fuzz/anopki_core_crl_fuzz -runs=1` | Pass locally | 2 runs completed. |

This local ZIP baseline is not enough to tag a release candidate. Release-closing evidence still needs a real Git working tree, Go 1.25.11+ service test/build/lint/security jobs, GitHub Actions CI URL, ACME smoke evidence where applicable, and release workflow artifacts containing archives, `SHA256SUMS`, CycloneDX SBOM, cosign signatures, and cosign certificates.

## Local Repository Baseline Evidence - 2026-07-07

This evidence was gathered from the real Windows working tree after the ZIP
baseline. It is local verification evidence only; release-closing evidence still
needs CI run URLs and release workflow artifacts.

Environment observed locally:

| Tool | Observed value | Release impact |
| --- | --- | --- |
| Python | 3.14.6 | Docs and script validators ran locally. |
| Go | 1.26.4 windows/amd64 | Service tests, vet, build, and `govulncheck` ran locally with patched standard library. |
| WSL Go | 1.26.0 linux/amd64 | Race detector ran through WSL; `govulncheck` on this toolchain reports standard-library findings fixed by Go 1.26.4. |
| WSL GCC | Ubuntu 15.2.0 | Cgo race detector support was available through WSL. |
| CMake | 4.4.0-rc1 | Core configure/build ran locally. |

Local command results:

| Command | Result | Notes |
| --- | --- | --- |
| `git status --short --branch` | Pass | Clean `main...origin/main` at the start of this baseline. |
| `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-local.ps1` | Pass | `local verification ok`; includes docs, contract, security baseline, ACME harness tests, C++ configure/build/CTest, Go test/vet/build. |
| `wsl -- bash -lc "cd /mnt/d/project/AnoPKI/service && mkdir -p ../.gocache/wsl ../.gomodcache/wsl && GOCACHE=/mnt/d/project/AnoPKI/.gocache/wsl GOMODCACHE=/mnt/d/project/AnoPKI/.gomodcache/wsl CGO_ENABLED=1 go test -race ./..."` | Pass | Race detector completed under WSL. |
| `wsl -- bash -lc "cd /mnt/d/project/AnoPKI/service && mkdir -p ../.gocache/wsl ../.gomodcache/wsl && GOCACHE=/mnt/d/project/AnoPKI/.gocache/wsl GOMODCACHE=/mnt/d/project/AnoPKI/.gomodcache/wsl go run honnef.co/go/tools/cmd/staticcheck@latest ./..."` | Pass | `staticcheck` completed with exit code 0. |
| `wsl -- bash -lc "cd /mnt/d/project/AnoPKI/service && mkdir -p ../.gocache/wsl ../.gomodcache/wsl && GOCACHE=/mnt/d/project/AnoPKI/.gocache/wsl GOMODCACHE=/mnt/d/project/AnoPKI/.gomodcache/wsl go run github.com/securego/gosec/v2/cmd/gosec@latest ./..."` | Pass | `gosec` reported 0 issues across 26 files. |
| `wsl -- bash -lc "cd /mnt/d/project/AnoPKI/service && mkdir -p ../.gocache/wsl ../.gomodcache/wsl && GOCACHE=/mnt/d/project/AnoPKI/.gocache/wsl GOMODCACHE=/mnt/d/project/AnoPKI/.gomodcache/wsl go run golang.org/x/vuln/cmd/govulncheck@latest ./..."` | Blocked by WSL Go version | WSL Go 1.26.0 reported reachable standard-library findings fixed by Go 1.26.4. |
| `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` | Pass | Windows Go 1.26.4 returned `No vulnerabilities found.` |

## CI Baseline Evidence - 2026-07-07

GitHub Actions run
<https://github.com/anothel/AnoPKI/actions/runs/28866431369> passed for commit
`8274f6b91779385e888eff7633c78ff79a464ddc`
(`docs: record local repository baseline evidence`).

Reported job results:

| Job | Result | Runtime |
| --- | --- | ---: |
| `docs` | Pass | 14s |
| `go-service` | Pass | 1m 22s |
| `cpp-core` | Pass | 41s |
| `cpp-fuzz-smoke` | Pass | 35s |
| Total workflow runtime | Pass | 2m 52s |

This closes the CI URL gap for the local repository baseline. Release-closing
evidence still needs release workflow artifacts containing archives,
`SHA256SUMS`, CycloneDX SBOM, cosign signatures, and cosign certificates.

## Required Evidence Per Release Candidate

The commands below are the per-candidate checklist. A future release needs its
own exact-commit evidence and approval gates; historical passes do not authorize
a new tag or publication.

- `python scripts/validate-docs.py`
- `python scripts/test_validate_docs.py`
- `python scripts/validate-community-boundary.py`
- `python scripts/test_validate_community_boundary.py`
- `python scripts/test_webhook_receiver_verification.py`
- `python scripts/test_verify_local.py`
- `python scripts/test_validate_version_metadata.py`
- `python scripts/validate-version-metadata.py`
- `python scripts/test_generate_release_metadata.py`
- `python scripts/test_verify_go_release.py`
- `python scripts/test_verify_recovery_drill.py`
- `python scripts/verify-recovery-drill.py --out-dir .tmp\recovery-evidence\verify-local`
- `python scripts/test_verify_status_outage_drill.py`
- `python scripts/verify-status-outage-drill.py --out-dir .tmp\status-outage-evidence\verify-local`
- `python scripts/test_verify_audit_replay_drill.py`
- `python scripts/verify-audit-replay-drill.py --out-dir .tmp\audit-replay-evidence\verify-local`
- `python scripts/test_verify_audit_integrity_drill.py`
- `python scripts/verify-audit-integrity-drill.py --out-dir .tmp\audit-integrity-evidence\verify-local`
- `python scripts/test_verify_authorization_boundary.py`
- `python scripts/verify-authorization-boundary.py --out-dir .tmp\authorization-boundary-evidence\verify-local`
- `python scripts/test_verify_issuer_rollover_drill.py`
- `python scripts/verify-issuer-rollover-drill.py --out-dir .tmp\issuer-rollover-evidence\verify-local`
- `python scripts/test_verify_postgres_recovery_drill.py`
- `python scripts/verify-postgres-recovery-drill.py --out-dir .tmp\postgres-recovery-evidence\verify-local`
- `python scripts/test_verify_multi_node_reliability.py`
- `python scripts/verify-multi-node-reliability.py --out-dir .tmp\multi-node-evidence\verify-local`
- `python scripts/test_verify_postgres_multi_node_failover.py`
- `python scripts/verify-postgres-multi-node-failover.py --out-dir .tmp\postgres-multi-node-failover-evidence\verify-local`
- `python scripts/test_validate_release_artifacts.py`
- `python scripts/test_validate_service_contracts.py`
- `python scripts/validate-service-contracts.py`
- `python scripts/test_validate_core_cli_contracts.py`
- `python scripts/validate-core-cli-contracts.py`
- `python scripts/test_validate_release_evidence.py`
- `python scripts/validate-release-evidence.py`
- `python scripts/test_security_baseline_scan.py`
- `python scripts/security-baseline-scan.py`
- `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\acme-smoke\test-run-certbot-smoke.ps1`
- `python scripts/verify-go-release.py --profile baseline --out-dir .tmp/go-evidence/verify-local`
- `python scripts/verify-go-release.py --profile full --out-dir .tmp/go-evidence/full`
- `go test ./...`
- `go test -race ./...`
- `go vet ./...`
- `go run honnef.co/go/tools/cmd/staticcheck@2026.1 ./...`
- `go run github.com/securego/gosec/v2/cmd/gosec@v2.25.0 ./...`
- `go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...`
- `go build -o .tmp\verify-local\anopki-service.exe ./cmd/anopki-service`
- `cmake -S . -B build`
- `cmake --build build --config Debug`
- `ctest --test-dir build -C Debug --output-on-failure`
- `cmake -S . -B build-fuzz -DANOPKI_ENABLE_FUZZING=ON -DCMAKE_CXX_COMPILER=clang++`
- `cmake --build build-fuzz --target anopki_core_csr_fuzz anopki_core_ocsp_fuzz anopki_core_crl_fuzz`
- `./build-fuzz/anopki_core_csr_fuzz -runs=1`
- `./build-fuzz/anopki_core_ocsp_fuzz -runs=1`
- `./build-fuzz/anopki_core_crl_fuzz -runs=1`
- release workflow artifact `anopki-go-verification.tar.gz` with passing baseline evidence
- release workflow artifact `anopki-postgres-multi-node-failover-verification.tar.gz` with passing issuance, CRL and Outbox PostgreSQL failover evidence
- release workflow artifact `anopki-audit-integrity-verification.tar.gz` with passing Memory, SQLite, PostgreSQL and API integrity evidence
- release workflow artifact `anopki-authorization-boundary-verification.tar.gz` with passing authentication, scope, timeout, redaction, Audit correlation and race evidence
- release workflow artifact containing SBOM output from `syft`
- release workflow artifact containing signature output from `cosign`
- compatibility matrix row evidence

On Windows hosts without a native C toolchain, run the race-detector check
through WSL and keep Go caches inside ignored workspace paths:

```powershell
wsl -- bash -lc "cd /mnt/d/project/AnoPKI/service && mkdir -p ../.gocache/wsl ../.gomodcache/wsl && GOCACHE=/mnt/d/project/AnoPKI/.gocache/wsl GOMODCACHE=/mnt/d/project/AnoPKI/.gomodcache/wsl CGO_ENABLED=1 go test -race ./..."
```

Run `govulncheck` with a patched Go toolchain. WSL Go `1.26.0` reports
standard-library findings fixed in Go `1.26.4`; Windows Go `1.26.4` returns
`No vulnerabilities found.` for the current tree.

## Community Product Profile Evidence

Every Community release candidate records the assembled target, not only a
dependency name.

| Profile | Required evidence | Release rule |
| --- | --- | --- |
| Community/OpenSSL | Exact Community commit, OpenSSL version, full contract/golden tests, provider policy, and artifact evidence | Public release candidate allowed only when the Community checklist passes. |

Required profile metadata:

- `edition=community`,
- `product_profile=community-openssl`,
- `selected_backend=openssl`,
- backend dependency and exact version,
- supported capability set,
- supported key-provider classes and exportability/production policy,
- `fallback_enabled=false` and `fallback_used=false`,
- `production_ready=false` while the exportable file provider is the only
  Community signing provider,
- `kcmvp_status=not_applicable`.

External product-profile, SDK, commercial, and validation evidence is maintained
outside this Community repository and must not be presented as Community release
evidence.

## Current Community Backend Evidence

| Field | Current value | Evidence |
| --- | --- | --- |
| Product profile | Community/OpenSSL | Build configuration and version metadata. |
| Selected adapter | Community OpenSSL adapter | CMake configure output, OpenSSL version, CTest, and Core CLI contracts. |
| External adapter used | No | Community boundary validation. |
| Fallback used | No | Configuration and negative boundary tests. |
| KeyProvider policy | File provider only; exportable; production use rejected by default, explicit opt-in only; core signing evidence required | `/version`, `anopki-release-metadata.json`, and provider-boundary tests. |

## Backend Control Evidence

Each candidate records the output of:

```text
anopki-core backend info
```

The JSON must match the assembled artifact and includes `product_profile`,
`edition`, `selected_backend`, `fallback_enabled`, dependency/version, readiness,
capabilities, ABI version, and build fingerprint. The Go service parses this
strictly at startup and exposes it under `GET /version`. The release workflow
also stores the raw control output as `anopki-backend-info.json` and generates
`anopki-release-metadata.json` with exact version/commit, provider policy,
`fallback_used=false`, `production_ready=false`, and
`kcmvp_status=not_applicable`.

The OpenSSL build fingerprint is a deterministic `sha256:` value derived from
product profile, edition, backend ABI, AnoPKI version, compiler identity/version,
and configured OpenSSL version. These release/configuration records do not
replace per-operation `core_signing` evidence. Community/OpenSSL requires the
complete Community operation capability set.


## Key Provider Evidence

Each signing-capable release candidate records the provider result from the
actual C++ signing path, not only the Go readiness preflight.

Required fields:

| Field | Required value/evidence for this slice |
| --- | --- |
| operation | `certificate_issue`, `crl_generate_sign`, or `ocsp_response_sign` |
| product profile | `community-openssl` |
| selected backend | `openssl` |
| evidence source | `core_signing`; never readiness-only classification |
| provider ID/class | `file` / `file` |
| reference class | `file` or bare-path compatibility; raw path omitted |
| readiness | actual C++ acquire result |
| exportability | `exportable` |
| requested signature algorithm | tested request value |
| key algorithm compatibility | pass or stable `provider.algorithm_mismatch` |
| signer certificate binding | pass or stable `provider.key_binding_mismatch` |
| signing result | `X509_sign`/`X509_CRL_sign`/`OCSP_basic_sign` success or stable `provider.sign_failed` |
| fallback used | `false` |
| result code | `ok`, emitted only after cryptographic signing succeeds |
| production policy | exportable file provider rejected |
| golden result | existing certificate, CRL, and OCSP golden fixtures unchanged |
| boundary result | `issue.cpp`, `crl.cpp`, and `ocsp.cpp` contain no direct signing-key file open/PEM private-key read |

Evidence must include:

- full Community CTest result from the reviewed repository commit,
- certificate, CRL, and OCSP OpenSSL golden fixture results,
- `file:` and bare-path success tests,
- RSA and ECDSA success coverage for certificate, CRL, and OCSP signing,
- non-interactive encrypted-PEM rejection on all three signing paths,
- all required negative provider tests,
- source-boundary validator and validator self-tests,
- single-provider resolver and test-only software-token contract test,
- evidence-mismatch and provider-failure no-fallback tests,
- missing/malformed sidecar and `fallback_used=true` rejection tests,
- `provider.evidence_failed` fail-closed test,
- certificate issuance-attempt persistence and legacy-unproven audit tests,
- exact OpenSSL/compiler/platform metadata,
- reviewed Community commit SHA.

`keyref.Provider.CheckReady=ready` is preflight evidence only and cannot replace
actual provider acquire/binding/signing evidence. The private sidecar must report
`evidence_source=core_signing`, the exact operation, verified binding,
`fallback_used=false`, and `result_code=ok`. Raw key references and paths are
prohibited. Certificate evidence is tied to the durable issuance attempt; CRL
and OCSP evidence is tied directly to their successful operation result.

Current scope statement:

```text
certificate issuance: FileKeyProvider implemented, exportable, local/dev only
CRL signing: FileKeyProvider implemented, exportable, local/dev only
OCSP response signing: FileKeyProvider implemented, exportable, local/dev only
test-only software-token resolver contract: implemented; not a runtime provider
real non-exportable provider: not implemented
fallback_used: false
production_ready: false for file-provider signing
```


## Whole-Repository Warning-As-Error Evidence — 2026-07-17

The latest cumulative Community source was configured with:

```text
-DCMAKE_CXX_FLAGS=-Wall -Wextra -Wpedantic -Werror
```

The complete C++ target set built successfully and the resulting CTest run
passed 14/14 tests, including RSA/ECDSA certificate, CRL, and OCSP paths,
encrypted-PEM rejection, backend-profile, FileKeyProvider, software-token
contract, Core CLI, and source-boundary tests.
This closes the previously recorded local warning blocker. Supported-Go and
remote candidate evidence remain separate pending gates.
