# Local verification for AnoPKI Community

Start at the repository root after the [quick start](../../README.md).
Use Windows PowerShell, Python 3 on PATH, Go 1.25.11+, CMake 3.20+, a C++20 compiler
and OpenSSL development libraries. Use a fresh shell for each section.

On Windows, set `OPENSSL_ROOT_DIR` to the vcpkg triplet root, not its `bin`
directory. Example:

```powershell
$env:OPENSSL_ROOT_DIR = "C:\vcpkg\installed\x64-windows"
```

The local verification wrapper also checks `VCPKG_ROOT`, the common
`C:\vcpkg\installed\x64-windows` path, and repo-local
`vcpkg_installed\x64-windows`. It adds the detected `bin` directory only to
the child verification process PATH, restores PATH afterward, and fails before
building if `libcrypto*.dll` is unavailable. A missing runtime commonly appears
as Windows exit `0xc0000135` when running CTest directly.

## Wrapper

Run the local wrapper for the default docs, release metadata, contract,
secret-baseline, ACME smoke harness, C++ build/test, Go test/vet, and Go
build checks:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-local.ps1
# local verification ok
```

To inspect the wrapped commands without running them:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-local.ps1 -List
```

## Individual commands

Use these as a reference. The wrapper's `-List` output identifies its default checks.
Run database drills only with dedicated disposable PostgreSQL instances and the
specified tooling. Never supply a shared or production DSN.

```powershell
python scripts\validate-docs.py
# docs ok

python scripts\test_validate_docs.py
# docs validator tests ok

python scripts\test_webhook_receiver_verification.py
# webhook receiver verification tests passed: 10

python scripts\test_verify_local.py
# verify-local tests ok

python scripts\test_validate_version_metadata.py
# version metadata tests ok

python scripts\validate-version-metadata.py
# version metadata ok

python scripts\test_generate_release_metadata.py
# release metadata generator tests ok

python scripts\test_verify_go_release.py
# Go release verification runner tests ok

python scripts\verify-go-release.py --profile baseline --out-dir .tmp\go-evidence\verify-local
# requires Go 1.25.11+ and writes redacted JSON/Markdown/log evidence

python scripts\test_verify_recovery_drill.py
# recovery drill tests passed: 5

python scripts\verify-recovery-drill.py --out-dir .tmp\recovery-evidence\verify-local
# recovery drill passed: 12 checks

python scripts\test_verify_status_outage_drill.py
# status outage drill tests passed: 5

python scripts\verify-status-outage-drill.py --out-dir .tmp\status-outage-evidence\verify-local
# requires Go 1.25.11+ and proves CRL/OCSP failure and recovery semantics

python scripts\test_verify_audit_replay_drill.py
# audit/replay drill tests passed: 5

python scripts\verify-audit-replay-drill.py --out-dir .tmp\audit-replay-evidence\verify-local
# requires Go 1.25.11+ and proves idempotent audit repair and scoped dead-letter recovery

python scripts\test_verify_audit_integrity_drill.py
# Audit integrity drill tests passed: 8

python scripts\verify-audit-integrity-drill.py --out-dir .tmp\audit-integrity-evidence\verify-local
# requires Go 1.25.11+; local run proves Memory/SQLite/API integrity and release CI additionally requires PostgreSQL parity

python scripts\test_verify_authorization_boundary.py
# authorization boundary drill tests passed: 7

python scripts\verify-authorization-boundary.py --out-dir .tmp\authorization-boundary-evidence\verify-local
# requires Go 1.25.11+ and proves authentication/scope ordering, timeout, redaction, Audit correlation and race-clean behavior

python scripts\test_verify_issuer_rollover_drill.py
# issuer rollover drill tests passed: 5

python scripts\verify-issuer-rollover-drill.py --out-dir .tmp\issuer-rollover-evidence\verify-local
# requires Go 1.25.11+ and proves atomic same-root rollover and rollback semantics

python scripts\test_verify_multi_node_reliability.py
# multi-node reliability drill tests passed: 5

python scripts\verify-multi-node-reliability.py --out-dir .tmp\multi-node-evidence\verify-local
# requires Go 1.25.11+ and proves single-writer issuance, CRL and Outbox lease semantics

python scripts\test_verify_postgres_multi_node_failover.py
# PostgreSQL multi-node failover drill tests passed: 13

$env:ANOPKI_POSTGRES_FAILOVER_DSN = "postgres://anopki:anopki@localhost:5432/anopki_test?sslmode=disable"
python scripts\verify-postgres-multi-node-failover.py --out-dir .tmp\postgres-multi-node-failover-evidence\verify-local
# requires Go 1.25.11+ and PostgreSQL; proves lease-expiry takeover, stale-writer rejection and traffic shift

python scripts\test_verify_postgres_recovery_drill.py
# PostgreSQL recovery drill tests passed: 5

# Optional full PostgreSQL 16 drill; requires psql, pg_dump, pg_restore and a disposable DSN.
$env:ANOPKI_POSTGRES_RECOVERY_DSN = "postgres://anopki:anopki@localhost:5432/anopki_recovery_control?sslmode=disable"
python scripts\verify-postgres-recovery-drill.py --out-dir .tmp\postgres-recovery-evidence\verify-local
# requires Go 1.25.11+ and proves transaction rollback plus pg_dump/pg_restore state preservation

python scripts\test_validate_release_artifacts.py
# release artifact tests ok

python scripts\test_validate_service_contracts.py
# service contract validator tests ok

python scripts\validate-service-contracts.py
# service contracts ok

python scripts\test_validate_core_cli_contracts.py
# core CLI contract validator tests ok

python scripts\validate-core-cli-contracts.py
# core CLI contracts ok

python scripts\test_validate_release_evidence.py
# release evidence validator tests ok

python scripts\validate-release-evidence.py
# release evidence ok

python scripts\test_security_baseline_scan.py
# security baseline scan tests ok

python scripts\security-baseline-scan.py
# secret baseline scan ok

powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\acme-smoke\test-run-certbot-smoke.ps1
# run-certbot-smoke tests passed

cmake -S . -B build
# configure succeeds

cmake --build build --config Debug
# build succeeds

ctest --test-dir build -C Debug --output-on-failure
# all C++ tests pass

Push-Location service
go test ./...
# all listed packages exit ok

go vet ./...
# exit 0

go build -o .tmp\verify-local\anopki-service.exe ./cmd/anopki-service
# exit 0
Pop-Location
```

## Local ACME issuance

Use a fresh disposable directory and provide lego at the path below.
Review the [harness instructions](../../scripts/acme-smoke/README.md) first.

For a 10-minute local issuance smoke, build the core CLI, then let the ACME
harness start a temporary service and issue through lego:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 `
  -Client lego `
  -LegoPath .tmp\lego-bin\lego.exe `
  -StartService `
  -Run `
  -DirectoryTimeoutSec 60 `
  -WorkDir .tmp\acme-smoke-verify `
  -DbDsn .tmp\acme-smoke-verify\anopki.db `
  -ServiceBin .tmp\acme-smoke-verify\anopki-service.exe `
  -ServiceLogDir .tmp\acme-smoke-verify\service-logs `
  -HTTPSProxyBin .tmp\acme-smoke-verify\acme-https-proxy.exe
```
