#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Certbot issuance and elapsed-time renewal against ANOPKI_ENV=production and
# PostgreSQL, with HTTP-01 on a private address and port 80. No test overrides.
#
# Run as root on a throwaway Linux host, at the repository root. Needs Go, jq,
# iproute2, OpenSSL and a local PostgreSQL server that listens on 127.0.0.1.
#   run-production-renewal.sh <certbot> <anopki-core> [validity-seconds]
# The default validity is 24 hours, so the renewal happens after 13 hours. A
# short value such as 600 checks the same path quickly.
set -euo pipefail
umask 077

CERTBOT=$(realpath "$1") CORE=$(realpath "$2") VALIDITY=${3:-86400}
WAIT=$((VALIDITY * 13 / 24))
NAME=web-01.anopki-acme-test.internal ADDRESS=10.213.77.5
BASE=http://127.0.0.1:18080 DATABASE=anopki_acme_production_test
STAGE=setup SERVICE_PID='' WEB_PID='' ADDRESS_ADDED='' DATABASE_CREATED=''
ROOT=$(mktemp -d /tmp/anopki-acme-production.XXXXXX)
export NO_PROXY=127.0.0.1 no_proxy=127.0.0.1

as_postgres() { (cd / && runuser -u postgres -- "$@"); }
finish() {
  local rc=$?
  set +e
  [ -z "$SERVICE_PID" ] || { kill "$SERVICE_PID"; wait "$SERVICE_PID"; } 2>/dev/null
  [ -z "$WEB_PID" ] || { kill "$WEB_PID"; wait "$WEB_PID"; } 2>/dev/null
  if [ -n "$DATABASE_CREATED" ]; then
    as_postgres dropdb --if-exists "$DATABASE"
    as_postgres dropuser --if-exists "$DATABASE"
  fi
  if [ -n "$ADDRESS_ADDED" ]; then
    ip address del "$ADDRESS/32" dev lo
    grep -v " $NAME\$" /etc/hosts > "$ROOT/hosts"
    cat "$ROOT/hosts" > /etc/hosts # Keep the inode; containers bind-mount it.
  fi
  rm -rf "$ROOT"
  # Never print logs: they contain signed requests and credentials.
  [ "$rc" = 0 ] || echo "FAILED at stage: $STAGE" >&2
}
trap finish EXIT

[ "$(id -u)" = 0 ]
[ "$("$CERTBOT" --version)" = "certbot 5.6.0" ]
# Certbot reads these files even with --config-dir.
[ ! -e /etc/letsencrypt/cli.ini ]
[ ! -e "${XDG_CONFIG_HOME:-$HOME/.config}/letsencrypt/cli.ini" ]

STAGE=service-build
(cd service && go build -o "$ROOT/anopki-service" ./cmd/anopki-service)

STAGE=database
DB_PASSWORD=$(openssl rand -hex 24)
[ -z "$(as_postgres psql -Atc "SELECT 1 FROM pg_roles WHERE rolname = '$DATABASE' UNION SELECT 1 FROM pg_database WHERE datname = '$DATABASE'")" ]
DATABASE_CREATED=1
as_postgres psql -q <<< "CREATE ROLE $DATABASE LOGIN PASSWORD '$DB_PASSWORD'"
as_postgres createdb --owner="$DATABASE" --encoding=UTF8 --template=template0 "$DATABASE"
POSTGRES_VERSION=$(as_postgres psql -Atc 'SHOW server_version')
sql() { as_postgres psql -v ON_ERROR_STOP=1 -At -d "$DATABASE" -c "$1"; }

STAGE=private-address
if ip -o address show | grep -qF " $ADDRESS/"; then false; fi
ADDRESS_ADDED=1
ip address add "$ADDRESS/32" dev lo
echo "$ADDRESS $NAME" >> /etc/hosts
mkdir "$ROOT/webroot"
python3 -m http.server 80 --bind "$ADDRESS" --directory "$ROOT/webroot" > "$ROOT/web.log" 2>&1 &
WEB_PID=$!

STAGE=issuer-material
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256 -days 30 \
  -subj "/CN=AnoPKI ACME production test CA" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "$ROOT/ca.key" -out "$ROOT/ca.crt" 2> /dev/null

export ANOPKI_ENV=production ANOPKI_ADDR=127.0.0.1:18080 ANOPKI_CORE_BIN=$CORE
export ANOPKI_DB_DRIVER=pgx ANOPKI_DB_DSN="postgres://$DATABASE:$DB_PASSWORD@127.0.0.1:5432/$DATABASE"
export ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION=true ANOPKI_AUTH_MODE=api_key ANOPKI_ACME_NONCE_STORE=sql
ANOPKI_API_KEY_PEPPER=$(openssl rand -hex 32)
ANOPKI_BOOTSTRAP_API_KEY=$(openssl rand -hex 32)
export ANOPKI_API_KEY_PEPPER ANOPKI_BOOTSTRAP_API_KEY

start_service() {
  "$ROOT/anopki-service" >> "$ROOT/service.log" 2>&1 &
  SERVICE_PID=$!
  curl -s --retry 30 --retry-connrefused --retry-delay 1 --fail "$BASE/readyz" > /dev/null
}
api() {
  curl -sS --fail -X "$1" "$BASE$2" -H "Authorization: Bearer $ANOPKI_BOOTSTRAP_API_KEY" \
    -H 'Content-Type: application/json' "${@:3}"
}

STAGE=operator-setup
start_service
ISSUER_ID=$(jq -n --rawfile cert "$ROOT/ca.crt" --arg key "file:$ROOT/ca.key" \
  '{name: "acme-ca", kind: "root_ca", certificate_pem: $cert, key_ref: $key}' | api POST /issuers -d @- | jq -er .id)
PROFILE_ID=$(jq -n --arg issuer "$ISSUER_ID" --arg name "$NAME" --argjson validity "$VALIDITY" '{
    name: "acme-server", issuer_id: $issuer, validity_period_seconds: $validity,
    allowed_dns_patterns: [$name], allowed_signature_algorithms: ["ecdsa_with_sha256"],
    key_usage: {critical: true, values: ["digital_signature"]},
    extended_key_usage: {values: ["server_auth"]}, basic_constraints: {critical: true, ca: false},
    subject_key_identifier: true, authority_key_identifier: true
  }' | api POST /certificate-profiles -d @- | jq -er .id)
IDENTITY_ID=$(api POST /identities -d '{"type": "machine", "name": "acme-clients", "owner": "test", "team": "test",
  "service": "test", "environment": "production", "deployment_target": "test"}' | jq -er .id)

STAGE=service-start
kill "$SERVICE_PID"; wait "$SERVICE_PID" || true
export ANOPKI_ACME_IDENTITY_ID=$IDENTITY_ID ANOPKI_ACME_ISSUER_ID=$ISSUER_ID ANOPKI_ACME_PROFILE_ID=$PROFILE_ID
export ANOPKI_ACME_DEFAULT_VALIDITY="${VALIDITY}s" ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES="$ADDRESS/32"
start_service
echo "Certbot 5.6.0, ANOPKI_ENV=production, PostgreSQL $POSTGRES_VERSION, HTTP-01 on $ADDRESS:80, validity ${VALIDITY}s"

certbot_run() {
  "$CERTBOT" "$@" --config-dir "$ROOT/config" --work-dir "$ROOT/work" --logs-dir "$ROOT/logs" \
    --non-interactive >> "$ROOT/certbot.log" 2>&1
}
LIVE=$ROOT/config/live/$NAME
serial() { openssl x509 -in "$LIVE/cert.pem" -noout -serial; }
check_certificate() {
  openssl verify -CAfile "$ROOT/ca.crt" -verify_hostname "$NAME" "$LIVE/cert.pem" > /dev/null
  [ "$(openssl x509 -in "$LIVE/cert.pem" -noout -pubkey)" = "$(openssl pkey -in "$LIVE/privkey.pem" -pubout)" ]
}
# Valid orders, valid authorizations, certificates.
counts() {
  sql "SELECT (SELECT count(*) FROM acme_orders WHERE status = 'valid') || '/' ||
    (SELECT count(*) FROM acme_authorizations WHERE status = 'valid') || '/' || (SELECT count(*) FROM certificates)"
}

STAGE=initial-issuance
certbot_run certonly --server "$BASE/acme/directory" --webroot -w "$ROOT/webroot" --agree-tos \
  --email ops@example.internal --no-eff-email --cert-name "$NAME" -d "$NAME"
check_certificate
FIRST=$(serial)
[ "$(counts)" = 1/1/1 ]

STAGE=ordinary-renew-before-due
certbot_run renew --no-random-sleep-on-renew
[ "$(serial)" = "$FIRST" ]
[ "$(counts)" = 1/1/1 ]
echo "Issued. Before the due time, certbot renew changed nothing. Waiting ${WAIT}s."

STAGE=waiting
START=$(cut -d. -f1 /proc/uptime) WALL=$(date +%s)
while ELAPSED=$(($(cut -d. -f1 /proc/uptime) - START)); [ "$ELAPSED" -lt "$WAIT" ]; do
  kill -0 "$SERVICE_PID"
  sleep $((WAIT - ELAPSED < 30 ? WAIT - ELAPSED : 30))
done
DRIFT=$(($(date +%s) - WALL - ELAPSED))
[ "${DRIFT#-}" -lt 60 ] # A clock change or a suspended host makes the result invalid.
[ "$(serial)" = "$FIRST" ]
curl -sS --fail "$BASE/readyz" > /dev/null

STAGE=elapsed-renewal
certbot_run renew --no-random-sleep-on-renew
check_certificate
[ "$(serial)" != "$FIRST" ]
[ "$(counts)" = 2/2/2 ]

STAGE=audit-integrity
[ "$(api GET /audit-events/integrity | jq -r .valid)" = true ]
echo "PASS: renewed after ${ELAPSED}s without --force-renewal; valid orders/authorizations/certificates 2/2/2; audit chain valid"
