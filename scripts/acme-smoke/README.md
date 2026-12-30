# ACME smoke harness

This directory is for live ACME-client compatibility checks against a local
`anopki-service`.

The harness is intentionally small: it checks the ACME directory endpoint,
prints the exact client command, and can run it when `-Run` is supplied.
Preflight mode does not require an ACME client to be installed. Live run mode
requires the selected client and exits `2` when it is missing.

See the root [contributing guide](../../CONTRIBUTING.md) before changing the
harness, and the root [security policy](../../SECURITY.md) before using
smoke-only environment variables around real infrastructure.

## Current local status

The current Windows workspace shell does not have these clients on `PATH`:

- `certbot`
- `lego`
- `step`

Certbot remains the default client. Certbot 5.6.0 on this Windows non-admin
shell exits before ACME traffic with:

```text
certbot must be run on a shell with administrative rights
```

Use `-Client lego` as the local non-admin fallback when you need live ACME
traffic from this shell. In this workspace, lego `v4.35.2+dev-release` at
`.tmp\lego-bin\lego.exe` has completed a live HTTP-01 run through certificate
response with the harness-started service.

A historical local report records WSL certbot 5.6.0 with PowerShell 7.6.3
completing HTTP-01 (this is not the pinned Linux CI evidence):

```bash
pwsh -NoProfile -ExecutionPolicy Bypass -File scripts/acme-smoke/run-certbot-smoke.ps1 -CertbotPath /snap/bin/certbot -WorkDir .tmp/acme-smoke-certbot-wsl -StartService -DirectoryTimeoutSec 60 -Run
```

## Service modes

You can run against a separately started service, or let the harness start a
temporary local service with `-StartService`.

### Separate service

Start the service separately when you want to control the service process:

```powershell
cd service
$env:ANOPKI_ADDR = "127.0.0.1:8080"
$env:ANOPKI_DB_DRIVER = "sqlite"
$env:ANOPKI_DB_DSN = "..\.tmp\acme-smoke\anopki.db"
$env:ANOPKI_CORE_BIN = "..\build\Debug\anopki-core.exe"
$env:ANOPKI_ACME_HTTP01_BASE_URL = "http://127.0.0.1:5002"
go run .\cmd\anopki-service
```

Then verify the ACME directory in preflight mode:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1
```

Run certbot when preflight is clean and certbot is installed:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 -Run
```

### Harness-started service

Use `-StartService` when you want the harness to start `anopki-service`
with temporary SQLite state:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 -StartService
```

For a live certbot run with the harness-started service:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 -StartService -Run
```

`-StartService` starts the service with:

- `ANOPKI_DB_DRIVER=sqlite`
- a temporary SQLite database under `.tmp\acme-smoke`
- `ANOPKI_ACME_HTTP01_BASE_URL=http://127.0.0.1:{Http01Port}`
- `ANOPKI_ACME_BOOTSTRAP_DEFAULTS=true`
- `ANOPKI_ACME_BOOTSTRAP_ISSUER_KEY_REF=.tmp\acme-smoke\acme-smoke-issuer.key`
- workspace-local Go build cache under `.gocache` and the current Go module cache
- a temporary service binary under `.tmp\acme-smoke`

Logs and temporary state are written under `.tmp\acme-smoke`.

## Client selection

`-Client` selects the ACME client runner:

- `certbot`: default runner.
- `lego`: fallback runner for Windows non-admin shells where certbot exits
  before ACME traffic.

`-LegoPath` defaults to `lego`. If lego is installed with `go install`, copy or
place the binary at:

```text
.tmp\lego-bin\lego.exe
```

Live lego smoke with harness-started service:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 -Client lego -LegoPath .tmp\lego-bin\lego.exe -StartService -Run -DirectoryTimeoutSec 60
```

The lego runner uses the same local HTTP-01 webroot server and service override
as certbot. For local HTTPS ACME directory compatibility, the harness starts a
temporary HTTPS loopback proxy and passes `--tls-skip-verify` to lego.

## Preflight and live run

The default mode is preflight. It does not invoke the selected client and works
without certbot or lego installed. Use it to verify the local service and
inspect the client command that would be run.

`-Run` performs the live ACME client smoke. In this mode, the selected client
must be available on `PATH` or passed with `-CertbotPath` / `-LegoPath`; if it
is missing, the harness exits `2`.

The default challenge mode is `webroot`. The harness starts a local Python
static-file server on `127.0.0.1:{Http01Port}` and passes webroot options to
the selected client. This avoids binding an ACME client standalone to a local
port.

Standalone mode is still available:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\acme-smoke\run-certbot-smoke.ps1 -ChallengeMode standalone -Run
```

On Windows, certbot 5.6.0 exits before ACME traffic unless the shell has
administrative rights, even in webroot mode. In a non-admin shell this harness
can verify service startup and print the certbot command, but the live certbot
run stops at certbot's own administrative-rights check. Use the lego fallback
for a non-admin live HTTP-01 smoke, or run certbot from Linux/WSL.

## HTTP-01 local limitation

By default, `AnoPKI` validates HTTP-01 by fetching:

```text
http://{identifier}/.well-known/acme-challenge/{token}
```

That means a local certbot smoke would normally need the requested domain to
resolve to the machine running certbot, and certbot standalone would need to
answer on port 80.

For smoke tests, set:

```powershell
$env:ANOPKI_ACME_HTTP01_BASE_URL = "http://127.0.0.1:5002"
```

Then the service fetches the challenge token from that base URL while certbot
answers on `-Http01Port 5002`.

The default smoke domain is:

```text
edge-01.example.test
```

For local-only testing without the override, map it to loopback in the system
hosts file, or change `-Domain` to a name that resolves locally. On Windows,
binding port 80 may require an elevated shell.

DNS-01 is out of scope for this harness.

## Pinned Linux Certbot CI reproduction

After building the Community/OpenSSL core, with Go and `pwsh` available:

```bash
python3.12 -m venv .tmp/certbot-venv
.tmp/certbot-venv/bin/python -m pip install -r scripts/acme-smoke/certbot-requirements.txt
.tmp/certbot-venv/bin/python -m pip check
bash scripts/acme-smoke/run-live-certbot.sh .tmp/certbot-venv/bin/certbot build-certbot/anopki-core
```

Run from the repository root, with loopback ports 8080 and 5002 free. This
wrapper gives every run fresh private state, uses the unchanged PowerShell
harness and checks the returned certificate using OpenSSL. It suppresses
sensitive raw client/responder logs and removes its temporary directory on
exit. Only fixed stages and public certificate metadata reach CI output.
The locked Python dependency set targets Linux/Python 3.12. See the
[compatibility matrix](../../docs/acme-client-compatibility.md) for evidence
classification and limitations. The existing lego lane remains separate.

## Pinned Linux Certbot forced renewal

After provisioning the same pinned Certbot environment and Community/OpenSSL
core, run from the repository root (Go, Python and OpenSSL required):

```bash
python3 scripts/acme-smoke/run_live_renewal.py .tmp/certbot-venv/bin/certbot build-renewal/anopki-core
```

The default command runs forced renewal followed by the fresh-order check
described below. Each case gets its own service, HTTP-01 responder, SQLite
database, Certbot account and lineage on loopback. The first case performs:

1. Initial `certonly --webroot` for `edge-01.example.test`, with a 24-hour
   certificate and the isolated service directory explicitly selected.
2. Ordinary `renew --cert-name edge-01.example.test --no-random-sleep-on-renew`.
   The fresh certificate is not due. The runner requires the skip result and
   unchanged certificate, account, archive version and one valid order.
3. The identical renewal invocation with `--force-renewal`. No server, domain,
   account or authenticator override is passed to either renewal invocation;
   Certbot restores them from its saved configuration. The runner requires a
   second valid order under the same account, fresh HTTP-01 authorization and
   token, and archive/live advancement to version 2. Both versions are checked
   with OpenSSL, including distinct serials and rotated leaf keys.

This proves **forced renewal**, not ordinary renewal of an aged certificate.
Certbot 5.6.0 defaults to renewal halfway through a lifetime shorter than ten
days. No clock, certificate, database or due-date configuration is altered to
make it due. Certbot may add `acme_renewal_info.ari_retry_after` bookkeeping;
all other renewal settings and the account files must remain unchanged.
ARI support is not established. Disabling random sleep only avoids Certbot's
scheduling delay; it does not change its due-date decision.

To run a single case, append one of these options on an isolated Linux host.
Only the elapsed-time case requires a separate long-running session.

- Append `--mode forced` for the forced-renewal case alone.
- Append `--mode elapsed` for a real 13-hour wait after the initial skip.
  Reserve at least 14 continuous hours. The runner uses the same ordinary
  renewal command twice, verifies the original order before the second call,
  and requires a new valid order, rotated leaf key and advanced lineage.
  A stopped service, clock discontinuity or missing renewal fails the run.
- Append `--mode fresh-order` to use the pinned Python ACME client with the
  newly created Certbot account. It requests a fresh order for the same DNS
  name, resubmits the old challenge and attempts premature finalization. Both
  requests must return HTTP 409 with an ACME malformed problem. The old order
  must stay valid, the new authorization pending and the certificate count one.
  Before the second order and after each rejection, the local service must
  report exactly one successful signing operation for issuance and no errors.

Record live outcomes separately from unit tests. Preserve only the sanitized
result and elapsed time. The runner removes the temporary account and keys.

Use a clean runner with neither `/etc/letsencrypt/cli.ini` nor
`$XDG_CONFIG_HOME/letsencrypt/cli.ini` (default `~/.config/letsencrypt/cli.ini`).
The runner refuses these ambient configuration files before invoking Certbot,
so inherited hooks, forced-renewal or key-reuse settings cannot affect evidence.
Passing an empty `--config` would still load those defaults in the pinned client.

The runner uses private mode-0700 temporary state and a restrictive file umask, captures
all child logs privately, stops the service/responder, and removes keys, DB,
Certbot lineage and raw logs on ordinary success and failure. It prints only
fixed stages and public certificate metadata; nothing private is uploaded.
Abrupt runner termination may leave state until ephemeral runner teardown.
See the [compatibility matrix](../../docs/acme-client-compatibility.md) for the
precise evidence and remaining limitations.

## Pinned Linux lego renewal

```sh
python3 scripts/acme-smoke/run_lego_renewal.py .tmp/lego-bin/lego build-acme/anopki-core
```

The separate `ACME lego renewal HTTP-01` CI lane installs lego v4.35.2 and
retains one account, certificate directory, issuer and running SQLite service.
The pinned client's `cmd/cmd_renew.go` defaults to `--days 30`, not dynamic
lifetime calculation. A fresh 24-hour smoke certificate is therefore already
eligible for ordinary renewal. The runner exercises:

1. Initial genuine `run` issuance.
2. `renew --dynamic --no-random-sleep`: not-due skip, with unchanged account,
   complete certificate storage and exactly one valid order.
3. Ordinary `renew --no-random-sleep`: a second valid order/certificate.
4. `renew --no-random-sleep --days -1`: unconditional renewal, a third valid
   order/certificate. Negative days is supported by the pinned client.

Unlike Certbot, lego requires the server, email, domains and challenge options
on renewal; the same arguments and saved `--path` are retained. No second `run`,
clock changes, database edits, certificate edits or ACME validation bypasses occur.
Lego requires HTTPS: this lane uses the existing throwaway loopback TLS proxy
and `--tls-skip-verify` for that adapter only. ACME JWS, nonce/replay, HTTP-01,
SSRF and signing validation remain unchanged.
Each renewal must preserve the exact account files and issuer, produce a fresh
valid HTTP-01 authorization, and leave prior orders/certificates unchanged.
OpenSSL checks each adjacent certificate pair against database-bound leaves and
the actual issuer: exact SAN, hostname, server purpose, validity, distinct
positive serials, private-key matches, rotated leaf public keys, and downloaded
chain/bundle assembly. Key rotation is asserted from evidence, not inferred from
success; `--reuse-key` is not passed or covered.

The existing deterministic `TestACMERenewalNewOrderRequiresFreshNonceAndAuthorization`
regression covers response nonce chaining, consumed nonce and exact JWS replay
rejection, and authorization-before-signing for renewed orders. This is separate
from live client evidence; the live runner does not inject malicious replays.
Private logs, keys and databases are mode-restricted and deleted on normal
success/failure, never uploaded. Abrupt termination can leave state until runner
teardown. ARI, aged dynamic renewal, restart recovery, multi-name renewal,
revocation, public DNS/port-80 operation, DNS-01 and EAB are not established.
This remains evaluation-only evidence, not production readiness or general
RFC 8555 conformance. Issue #5 and signed alpha.1 assets are unaffected.

## Production mode, PostgreSQL and a private address

`run-production-renewal.sh` checks the operator configuration instead of the
smoke overrides: `ANOPKI_ENV=production`, API-key authentication, PostgreSQL,
the `ANOPKI_ACME_*_ID` settings, and real HTTP-01 fetches on port 80 of a private
address allowed by `ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES`. It uses a locally
generated CA with a file key.

Run it as root on a throwaway Linux host with a local PostgreSQL server. It adds
one loopback address, one `/etc/hosts` line, one database and one role, and
removes them on exit. If the host stops abruptly, remove them by hand.

```bash
sudo env "PATH=$PATH" scripts/acme-smoke/run-production-renewal.sh \
  .tmp/certbot/bin/certbot build/anopki-core
```

It issues with Certbot 5.6.0, checks that an ordinary `renew` does nothing yet,
waits 13 hours, then checks that the same ordinary `renew` replaces the 24-hour
certificate. A third argument sets a shorter validity in seconds: `240` runs the
same path in about two minutes, but is not elapsed 13-hour evidence. The host
must not sleep during the wait; a clock difference fails the run. This lane does
not run in CI, and does not cover TLS in front of the service.
