# AnoPKI Community

**Evaluation only** · OpenSSL · MPL-2.0

AnoPKI Community manages certificates for private PKI. Submit a signing request,
apply approval policy, issue a certificate and publish its revocation status
through a single Go HTTP service backed by a C++20 core.

[Quick start](#quick-start) · [Linux server](docs/runbooks/linux-single-server.md) · [API guide](service/README.md) · [Documentation](docs/INDEX.md) · [Current status](#current-status)

The published `v0.1.0-alpha.1` is for evaluation. The examples below use `main`.

## What you can do

- Register identities, issuers and profiles, then approve or reject enrollments.
- Issue, renew, reissue, suspend and revoke certificates. Publish CRLs and answer OCSP requests.
- Inspect audit records and deliver lifecycle events through webhooks with retries.
- Exercise selected ACME HTTP-01 flows. Check the [client scenarios](docs/acme-client-compatibility.md) before choosing a client.

## Architecture

```mermaid
flowchart TD
    A[REST and ACME clients] --> B[Go HTTP service]
    B --> C[Lifecycle and policy]
    C --> D[SQLite or PostgreSQL]
    C --> E[Audit and webhook delivery]
    C --> F[anopki-core CLI]
    F --> G[OpenSSL]
```

This repository builds `community-openssl`. Enterprise profiles belong to a separate repository.
The build fixes the backend for each artifact. There is no automatic fallback.
See the [backend strategy](docs/reference/crypto-backend-strategy.md).

## Quick start

Use a clean development shell at the repository root with Go 1.25.11+,
CMake 3.20+, Python 3 on PATH, a C++20 compiler, OpenSSL development libraries,
and the `openssl` CLI on PATH (needed for the manual demo; on Windows, Git for
Windows ships `C:\Program Files\Git\usr\bin\openssl.exe`).
Choose one platform. The examples use a local SQLite file in `service`.

> Development mode accepts `X-Actor` without credentials. Keep this example on
> loopback and use disposable data. Stop the service with Ctrl+C.

### Linux

Use a single-configuration generator such as Unix Makefiles.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DANOPKI_PRODUCT_PROFILE=community-openssl
cmake --build build --config Debug
./build/anopki-core backend info
(
  cd service || exit 1
  ANOPKI_ADDR=127.0.0.1:8080 ANOPKI_DB_DRIVER=sqlite ANOPKI_DB_DSN=anopki.db \
    ANOPKI_CORE_BIN="$PWD/../build/anopki-core" go run ./cmd/anopki-service
)
```

### Windows

Use PowerShell with a Visual Studio multi-configuration generator.
Adjust the vcpkg triplet root to match your installation.

```powershell
$env:OPENSSL_ROOT_DIR = "C:\vcpkg\installed\x64-windows"
cmake -S . -B build -DANOPKI_PRODUCT_PROFILE=community-openssl -DOPENSSL_ROOT_DIR="$env:OPENSSL_ROOT_DIR"
cmake --build build --config Debug
.\build\Debug\anopki-core.exe backend info
$env:ANOPKI_ADDR = "127.0.0.1:8080"
$env:ANOPKI_DB_DRIVER = "sqlite"
$env:ANOPKI_DB_DSN = "anopki.db"
$env:ANOPKI_CORE_BIN = (Resolve-Path .\build\Debug\anopki-core.exe).Path
Push-Location service
try { go run ./cmd/anopki-service } finally { Pop-Location }
```

### Check the service

Confirm that `backend info` reports `community-openssl`. In a second terminal,
list identities without creating a certificate. Expect HTTP 200 and a JSON response.

```bash
curl -i -H "X-Actor: local-demo" http://127.0.0.1:8080/identities
```

On Windows use `curl.exe` in place of `curl`. Follow the [manual demo](docs/runbooks/manual-demo.md)
to enroll an identity, approve a request and inspect the issued certificate.
For a single Linux server with PostgreSQL 16, see the [Linux single-server runbook](docs/runbooks/linux-single-server.md).

## Security

Before enabling network access, configure `api_key` authentication and transport protection.
Generate independent random values for the bootstrap token and pepper with a secret manager.
Keep them out of source control. Review the [security policy](SECURITY.md)
and [service configuration](service/README.md) for startup checks and scopes.

## Development

Run `ctest --test-dir build -C Debug --output-on-failure` from the root after building.
Run `go test ./...` from `service`. The full Windows checks also use PowerShell.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify-local.ps1
```

- [Local verification](docs/runbooks/local-verification.md) covers prerequisites, individual checks and optional drills.
- [Contributing](CONTRIBUTING.md) explains how to prepare a change.
- [Roadmap](docs/ROADMAP.md) and [release evidence](docs/reference/release-evidence.md) separate planned work from recorded results.

## License

Licensed under the Mozilla Public License, Version 2.0. See [LICENSE](LICENSE).

## Current Status

Engineering is active on the Community/OpenSSL evaluation scope. Published
`v0.1.0-alpha.1` is evaluation-only; subsequent mainline ACME work is not part
of that release. See [publication history](docs/reference/release-evidence.md)
and [verified client scenarios](docs/acme-client-compatibility.md).
No production readiness, stable API compatibility or general RFC 8555
conformance is claimed.
