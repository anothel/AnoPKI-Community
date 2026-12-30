# Linux Single-Server Runbook

Install, operate, back up, upgrade, and roll back `AnoPKI` on one server.

| Item | Supported here |
| --- | --- |
| Server | One Ubuntu 24.04 amd64 host |
| Database | PostgreSQL 16 on the same host, over its local socket |
| Signing keys | Key files, by explicit opt-in |
| Issuance | REST API, or Certbot and lego over HTTP-01 |

Read [file keys in production](production-deployment.md#file-keys-in-production)
before you start. Whoever controls this host can copy its signing key.

Run the commands as `root` in `bash`, in order, in one shell. Replace the example
names. Stop if a command fails.

## 1. Install The Packages

```bash
apt-get update
apt-get install -y postgresql-16 postgresql-client-16 openssl libssl3t64 libstdc++6 curl jq gnupg
```

## 2. Verify And Place The Release

Download these files from one GitHub release into an empty directory and change
to it:

- `anopki-service-v<version>-linux-amd64.tar.gz`
- `anopki-core-v<version>-linux-amd64.tar.gz`
- `SHA256SUMS` and `SHA256SUMS.sigstore.json`

Check the signature with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/),
then the checksums:

```bash
VERSION=1.0.0
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/anothel/AnoPKI-Community/.github/workflows/release.yml@refs/tags/v$VERSION" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

Both archives must report `OK`. Keep each version in its own directory. Always
switch `anopki-service` and `anopki-core` together:

```bash
install -d -m 0755 "/opt/anopki/releases/$VERSION"
tar -xzf "anopki-service-v$VERSION-linux-amd64.tar.gz" --no-same-owner -C "/opt/anopki/releases/$VERSION"
tar -xzf "anopki-core-v$VERSION-linux-amd64.tar.gz" --no-same-owner -C "/opt/anopki/releases/$VERSION"
"/opt/anopki/releases/$VERSION/anopki-core" backend info
ln -sfn "releases/$VERSION" /opt/anopki/current
```

`backend info` must report `community-openssl`.

## 3. Create The Account And Database

The service account logs in to PostgreSQL through the local socket. PostgreSQL
checks the operating system account, so there is no database password to store.

```bash
useradd --system --user-group --home-dir /var/lib/anopki --shell /usr/sbin/nologin anopki
install -d -o root -g root -m 0755 /etc/anopki
install -d -o anopki -g anopki -m 0700 /var/lib/anopki /etc/anopki/keys
runuser -u postgres -- createuser anopki
runuser -u postgres -- createdb --owner=anopki --encoding=UTF8 --template=template0 anopki
runuser -u anopki -- psql -d anopki -c 'SELECT current_user, version()'
```

## 4. Create The CA Offline

Do this step on a trusted machine that is not the server. `openssl` asks for a
passphrase for the root key. Keep `root.key` on that machine or on offline media.

```bash
umask 077
cat > ca.cnf <<'EOF'
[root]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[intermediate]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[ocsp]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
noCheck = yes
EOF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes-256-cbc -out root.key
openssl req -new -key root.key -subj "/O=Example/CN=Example Root CA" -out root.csr
openssl x509 -req -in root.csr -key root.key -sha384 -days 3650 -extfile ca.cnf -extensions root -out root.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out intermediate.key
openssl req -new -key intermediate.key -subj "/O=Example/CN=Example Issuing CA" -out intermediate.csr
openssl x509 -req -in intermediate.csr -CA root.crt -CAkey root.key -sha384 -days 1825 -extfile ca.cnf -extensions intermediate -out intermediate.crt

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ocsp.key
openssl req -new -key ocsp.key -subj "/O=Example/CN=Example OCSP" -out ocsp.csr
openssl x509 -req -in ocsp.csr -CA intermediate.crt -CAkey intermediate.key -sha256 -days 365 -extfile ca.cnf -extensions ocsp -out ocsp.crt
openssl verify -CAfile root.crt -untrusted intermediate.crt intermediate.crt ocsp.crt
```

`AnoPKI` rejects an issuer certificate without a subject key identifier, and it
cannot use an encrypted key file. The OCSP certificate lasts one year; put its
renewal in your calendar.

Copy `root.crt`, `intermediate.crt`, `intermediate.key`, `ocsp.crt`, and
`ocsp.key` to the server over a protected channel. In that directory on the
server:

```bash
install -o anopki -g anopki -m 0600 intermediate.key ocsp.key /etc/anopki/keys/
install -m 0644 root.crt intermediate.crt ocsp.crt /etc/anopki/
shred -u intermediate.key ocsp.key
```

Also delete the unencrypted `intermediate.key` and `ocsp.key` from the machine
that created them, unless they are your encrypted offline backup.

## 5. Configure And Start

The settings file holds secrets, so only `root` can read it. `systemd` reads it
before it switches to the service account.

```bash
(
  umask 077
  cat > /etc/anopki/anopki.env <<EOF
ANOPKI_ENV=production
ANOPKI_ADDR=127.0.0.1:8080
ANOPKI_DB_DRIVER=pgx
ANOPKI_DB_DSN=host=/var/run/postgresql user=anopki dbname=anopki
ANOPKI_CORE_BIN=/opt/anopki/current/anopki-core
ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION=true
ANOPKI_AUTH_MODE=api_key
ANOPKI_API_KEY_PEPPER=$(openssl rand -hex 32)
ANOPKI_BOOTSTRAP_API_KEY=$(openssl rand -hex 32)
ANOPKI_ACME_NONCE_STORE=sql
ANOPKI_EXPIRATION_SCAN_ENABLED=true
EOF
)
cat > /etc/systemd/system/anopki.service <<'EOF'
[Unit]
Description=AnoPKI service
Wants=network-online.target
After=network-online.target postgresql.service

[Service]
User=anopki
Group=anopki
EnvironmentFile=/etc/anopki/anopki.env
WorkingDirectory=/var/lib/anopki
ExecStart=/opt/anopki/current/anopki-service
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
UMask=0077
LimitCORE=0
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now anopki
```

Check the service:

```bash
BASE=http://127.0.0.1:8080
curl -sS --retry 10 --retry-connrefused --retry-delay 1 --fail-with-body "$BASE/readyz"
curl -sS "$BASE/version" | jq '{version, file_keys: .key_provider_policy.file_provider_allowed_in_production}'
```

Expect `{"status":"ok"}`, your version, and `"file_keys": true`. If the service
does not start, run `journalctl -u anopki`.

The service speaks plain HTTP on loopback. Before clients on other hosts use it,
put a TLS reverse proxy in front and set `ANOPKI_TRUSTED_PROXIES` to the proxy
address. Clients need `POST /ocsp` and `GET /issuers/{id}/crl` without
credentials.

## 6. Replace The Bootstrap Key

Create a named operator key, then disable the bootstrap key. Removing the
bootstrap key from the settings file does **not** disable it, because the
database keeps it.

```bash
api() {
  local method=$1 path=$2; shift 2
  curl -sS --fail-with-body -X "$method" "$BASE$path" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"
}
TOKEN=$(sed -n 's/^ANOPKI_BOOTSTRAP_API_KEY=//p' /etc/anopki/anopki.env)
TOKEN=$(api POST /api-keys -d '{"name":"ops-admin-1","actor":"ops-admin-1","scopes":["operator"]}' | jq -r .token)
BOOTSTRAP_ID=$(api GET /api-keys | jq -r '.[] | select(.name == "bootstrap") | .id')
api POST "/api-keys/$BOOTSTRAP_ID/disable" | jq -r .status
sed -i '/^ANOPKI_BOOTSTRAP_API_KEY=/d' /etc/anopki/anopki.env
systemctl restart anopki
```

Expect `disabled`. Store `$TOKEN` in your secret manager now; the service never
shows it again. Create a second operator key for another person the same way.

## 7. Register The Issuer

Use the address where clients will download the CRL. It is written into every
certificate, so choose it before you issue the first one.

```bash
CRL_URL=http://pki.example.internal/issuing-ca.crl
curl -sS --retry 10 --retry-connrefused --retry-delay 1 --fail-with-body "$BASE/readyz"
ISSUER_ID=$(jq -n --rawfile cert /etc/anopki/intermediate.crt --arg crl "$CRL_URL" '{
    name: "issuing-ca", kind: "intermediate_ca", certificate_pem: $cert,
    key_ref: "file:/etc/anopki/keys/intermediate.key", crl_distribution_points: [$crl]
  }' | api POST /issuers -d @- | jq -r .id)
jq -n --rawfile cert /etc/anopki/ocsp.crt '{
    name: "ocsp-1", certificate_pem: $cert, key_ref: "file:/etc/anopki/keys/ocsp.key"
  }' | api POST "/issuers/$ISSUER_ID/ocsp-responders" -d @- | jq -r .status
PROFILE_ID=$(jq -n --arg issuer "$ISSUER_ID" '{
    name: "internal-server", issuer_id: $issuer, validity_period_seconds: 7776000,
    allowed_dns_patterns: ["*.example.internal"],
    allowed_signature_algorithms: ["ecdsa_with_sha256"],
    key_usage: {critical: true, values: ["digital_signature"]},
    extended_key_usage: {values: ["server_auth"]},
    basic_constraints: {critical: true, ca: false},
    subject_key_identifier: true, authority_key_identifier: true
  }' | api POST /certificate-profiles -d @- | jq -r .id)
echo "ISSUER_ID=$ISSUER_ID PROFILE_ID=$PROFILE_ID"
```

Do not register the root as an issuer. Its key is not on this server, so
`GET /readyz` would fail.

## 8. Issue A Certificate

Production mode requires `owner`, `team`, and `service` on every identity. The
DNS names in the CSR and in the request must match exactly.

```bash
NAME=web-01.example.internal
IDENTITY_ID=$(jq -n --arg name "$NAME" '{
    type: "machine", name: $name, owner: "platform", team: "platform", service: "web",
    environment: "production", deployment_target: $name, allowed_dns_names: [$name]
  }' | api POST /identities -d @- | jq -r .id)

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$NAME.key" -out "$NAME.csr" -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME"
NOT_AFTER=$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)
ENROLLMENT_ID=$(jq -n --rawfile csr "$NAME.csr" --arg name "$NAME" --arg after "$NOT_AFTER" \
  --arg identity "$IDENTITY_ID" --arg issuer "$ISSUER_ID" --arg profile "$PROFILE_ID" '{
    identity_id: $identity, issuer_id: $issuer, profile_id: $profile, csr_pem: $csr,
    requested_subject: "CN=\($name)", requested_dns_names: [$name], requested_not_after: $after
  }' | api POST /enrollments -d @- | jq -r .id)
api POST "/enrollments/$ENROLLMENT_ID/approve" | jq -r .status
jq -n --arg id "$ENROLLMENT_ID" '{enrollment_id: $id}' | api POST /certificates -d @- > issued.json
CERT_ID=$(jq -r .id issued.json)
jq -r .certificate_pem issued.json > "$NAME.crt"
openssl verify -CAfile /etc/anopki/root.crt -untrusted /etc/anopki/intermediate.crt "$NAME.crt"
```

Expect `approved` and `OK`. In normal use, create the private key on the machine
that will use it and send only the CSR. Serve the certificate together with
`intermediate.crt`.

## 9. Renew

`renew` does not return a certificate. It creates a pending enrollment, which you
approve and issue like the first one. The old certificate stays valid until it
expires or you revoke it.

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout "$NAME.new.key" -out "$NAME.new.csr" -subj "/CN=$NAME" -addext "subjectAltName=DNS:$NAME"
NOT_AFTER=$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)
RENEWAL_ID=$(jq -n --rawfile csr "$NAME.new.csr" --arg after "$NOT_AFTER" \
  '{csr_pem: $csr, requested_not_after: $after}' | api POST "/certificates/$CERT_ID/renew" -d @- | jq -r .id)
api POST "/enrollments/$RENEWAL_ID/approve" | jq -r .status
jq -n --arg id "$RENEWAL_ID" '{enrollment_id: $id}' | api POST /certificates -d @- > renewed.json
jq -r .certificate_pem renewed.json > "$NAME.new.crt"
openssl verify -CAfile /etc/anopki/root.crt -untrusted /etc/anopki/intermediate.crt "$NAME.new.crt"
```

Install the new certificate and check the client before you revoke the old one.

## 10. Revoke And Publish Status

`reason` must be one of `key_compromise`, `ca_compromise`, `affiliation_changed`,
`superseded`, `cessation_of_operation`, `privilege_withdrawn`, or `unspecified`.

```bash
api POST "/certificates/$CERT_ID/revoke" -d '{"reason":"superseded"}' | jq -r .status
NEXT_UPDATE=$(date -u -d '+7 days' +%Y-%m-%dT%H:%M:%SZ)
jq -n --arg issuer "$ISSUER_ID" --arg crl "$CRL_URL" --arg next "$NEXT_UPDATE" \
  '{issuer_id: $issuer, distribution_point: $crl, next_update: $next}' | api POST /crls -d @- | jq -r .crl_number
curl -sS --fail-with-body "$BASE/issuers/$ISSUER_ID/crl" -o issuing-ca.crl.pem
openssl crl -in issuing-ca.crl.pem -noout -CAfile /etc/anopki/intermediate.crt
for cert in "$NAME.crt" "$NAME.new.crt"; do
  openssl ocsp -issuer /etc/anopki/intermediate.crt -cert "$cert" -url "$BASE/ocsp" \
    -CAfile /etc/anopki/root.crt -verify_other /etc/anopki/intermediate.crt
done
```

Expect `verify OK` for the CRL, `revoked` for the old certificate, and `good` for
the new one. The service does not publish CRLs on a schedule. Publish a new one
before `next_update`, for example from a daily timer.

The API returns the CRL as PEM. Clients that follow the distribution point
expect DER, so publish `openssl crl -in issuing-ca.crl.pem -outform DER`.

## 11. Back Up

A backup has two parts: the database, and `/etc/anopki` with the keys, the pepper
and the other settings. You need both. Without the pepper, no API key works.

Encrypt with a GPG public key. Keep its private key off this server. Import the
public key first, and compare its fingerprint with the original.

```bash
BACKUP_KEY=backup@example.internal
BACKUP_DIR=/var/backups/anopki
install -d -m 0700 "$BACKUP_DIR"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
(
  set -euo pipefail
  umask 077
  runuser -u anopki -- pg_dump --format=custom --no-owner --no-acl anopki |
    gpg --batch --trust-model always --encrypt --recipient "$BACKUP_KEY" --output "$BACKUP_DIR/anopki-db-$STAMP.dump.gpg"
  tar -C /etc -czf - anopki |
    gpg --batch --trust-model always --encrypt --recipient "$BACKUP_KEY" --output "$BACKUP_DIR/anopki-config-$STAMP.tar.gz.gpg"
  cd "$BACKUP_DIR"
  sha256sum "anopki-db-$STAMP.dump.gpg" "anopki-config-$STAMP.tar.gz.gpg" > "SHA256SUMS-$STAMP"
)
```

Copy the files to another host. Store the two archives apart from each other. The
settings archive contains the signing keys, so whoever can decrypt it can issue
certificates.

## 12. Test A Restore

Do this on a schedule. It restores into a second database and starts a second
copy of the service, so the running service is not touched. You need the backup
private key; use an isolated host if you do not want it on this server.

```bash
(cd "$BACKUP_DIR" && sha256sum --check "SHA256SUMS-$STAMP")
runuser -u postgres -- createdb --owner=anopki --encoding=UTF8 --template=template0 anopki_restore
(
  set -euo pipefail
  gpg --decrypt "$BACKUP_DIR/anopki-db-$STAMP.dump.gpg" |
    runuser -u anopki -- pg_restore --no-owner --no-acl --exit-on-error --dbname=anopki_restore
)
runuser -u anopki -- psql -d anopki_restore -c 'SELECT version, dirty FROM schema_migrations ORDER BY version'
systemd-run --unit=anopki-restore --uid=anopki --gid=anopki \
  --property=EnvironmentFile=/etc/anopki/anopki.env \
  env ANOPKI_ADDR=127.0.0.1:18080 ANOPKI_OUTBOX_ENABLED=false ANOPKI_EXPIRATION_SCAN_ENABLED=false \
  ANOPKI_DB_DSN='host=/var/run/postgresql user=anopki dbname=anopki_restore' /opt/anopki/current/anopki-service
RESTORED=http://127.0.0.1:18080
curl -sS --retry 10 --retry-connrefused --retry-delay 1 --fail-with-body "$RESTORED/readyz"
curl -sS -H "Authorization: Bearer $TOKEN" "$RESTORED/audit-events/integrity" | jq '{valid, event_count}'
curl -sS --fail-with-body "$RESTORED/issuers/$ISSUER_ID/crl" | openssl crl -noout -crlnumber -nextupdate
openssl ocsp -issuer /etc/anopki/intermediate.crt -cert "$NAME.crt" -url "$RESTORED/ocsp" \
  -CAfile /etc/anopki/root.crt -verify_other /etc/anopki/intermediate.crt
```

Expect versions `1` and `2` with `dirty` as `f`, `"valid": true`, the newest CRL
number, and `revoked` for the revoked certificate. Keep both worker settings
`false`: a restored copy must not send webhooks. Then remove the copy:

```bash
systemctl stop anopki-restore
runuser -u postgres -- dropdb anopki_restore
```

To rebuild a lost server, follow steps 1 to 3, unpack the settings archive into
`/etc`, restore into the empty `anopki` database, and install the unit from step 5.
Do not create a new `anopki.env`. Run `chown -R anopki:anopki /etc/anopki/keys`,
because account numbers can differ between hosts.

## 13. Upgrade

The service updates its schema when it starts, and there is no downgrade. The
backup you take here is the only way back.

`v0.1.0-alpha.1` on PostgreSQL cannot be upgraded. It wrote audit hashes that
never verify on PostgreSQL, and every later version refuses to add events to that
chain. Install into a new database instead.

1. Read the release notes. Test the upgrade on a restored copy first.
2. Verify and unpack the new version with step 2, but do not run its last line,
   which switches `current`.
3. Stop the service, then take a backup with step 11, so that nothing changes
   after the backup:

   ```bash
   OLD_VERSION=$(basename "$(readlink /opt/anopki/current)")
   systemctl stop anopki
   ```

4. Switch versions and start:

   ```bash
   ln -sfn "releases/$NEW_VERSION" /opt/anopki/current
   systemctl start anopki
   curl -sS --retry 10 --retry-connrefused --retry-delay 1 --fail-with-body "$BASE/readyz"
   curl -sS "$BASE/version" | jq -r .version
   api GET /audit-events/integrity | jq '{valid, event_count}'
   ```

5. Issue and revoke a test certificate with steps 8 and 10.

## 14. Roll Back

A rollback returns to the backup from before the upgrade. Everything done after
that backup is missing from the restored database. The worst case is a lost
revocation: **a certificate revoked after the backup becomes `good` again.** Keep
the failed database so that you can list what is missing.

Never start an old version on a database that a newer version has used. A
service from 1.0.0 on refuses to start when the database schema is newer than it
supports. It cannot detect a newer version that left the schema unchanged.

```bash
systemctl stop anopki
runuser -u postgres -- psql -v ON_ERROR_STOP=1 -c 'ALTER DATABASE anopki RENAME TO anopki_failed_upgrade'
runuser -u postgres -- createdb --owner=anopki --encoding=UTF8 --template=template0 anopki
(
  set -euo pipefail
  gpg --decrypt "$BACKUP_DIR/anopki-db-$STAMP.dump.gpg" |
    runuser -u anopki -- pg_restore --no-owner --no-acl --exit-on-error --dbname=anopki
)
LAST=$(runuser -u anopki -- psql -d anopki -Atc 'SELECT max(created_at) FROM audit_events')
ln -sfn "releases/$OLD_VERSION" /opt/anopki/current
systemctl start anopki
curl -sS --retry 10 --retry-connrefused --retry-delay 1 --fail-with-body "$BASE/readyz"
api GET /audit-events/integrity | jq '{valid, event_count}'
```

Then list what is missing. `LAST` must come from the restored database before the
service starts, because a running service adds new events:

```bash
runuser -u anopki -- psql -d anopki_failed_upgrade -v last="$LAST" <<'EOF'
SELECT created_at, action, resource_id FROM audit_events WHERE created_at > :'last' ORDER BY created_at;
SELECT c.serial_number, c.subject, r.reason, r.revoked_at
  FROM revocations r JOIN certificates c ON c.id = r.certificate_id WHERE r.revoked_at > :'last';
EOF
```

Before you reopen traffic:

1. Revoke those certificates again and publish a CRL. If clients already saw a
   CRL with a higher number, publish until the new number is higher.
2. Replace certificates that were issued after the backup. The restored service
   does not know them and cannot revoke them, and OCSP answers `unknown`.
3. Drop `anopki_failed_upgrade` only after both are done.

## 15. Serve Certbot And Lego

Optional. ACME clients need HTTPS in front of the service. They also need to be
reached by it: the service fetches `http://<name>/.well-known/acme-challenge/…`
on port 80 of each server that asks for a certificate.

Anyone who can reach `/acme/` can register an account. The profile is what limits
them, so list only the names that ACME clients may have. This example allows a
separate `web.example.internal` zone, not the whole domain.

First repeat step 8 with `NAME=pki.example.internal` for the service's own
certificate. Then put nginx in front. It publishes only `/acme/`, so the
management API stays on loopback:

```bash
NAME=pki.example.internal
apt-get install -y nginx
install -d -m 0700 /etc/nginx/tls
cat "$NAME.crt" /etc/anopki/intermediate.crt > /etc/nginx/tls/pki.crt
install -m 0600 "$NAME.key" /etc/nginx/tls/pki.key
cat > /etc/nginx/conf.d/anopki.conf <<'EOF'
server {
    listen 443 ssl;
    server_name pki.example.internal;
    ssl_certificate     /etc/nginx/tls/pki.crt;
    ssl_certificate_key /etc/nginx/tls/pki.key;

    location /acme/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
EOF
nginx -t
systemctl reload nginx
```

The service builds its ACME addresses from `Host` and `X-Forwarded-Proto`.
Clients fail if the proxy does not set both.

Now create the identity and profile for ACME orders, and allow the network of
your web servers. Private addresses outside
`ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES` are refused:

```bash
ACME_IDENTITY_ID=$(jq -n '{
    type: "machine", name: "acme-clients", owner: "platform", team: "platform", service: "web",
    environment: "production", deployment_target: "acme"
  }' | api POST /identities -d @- | jq -r .id)
ACME_PROFILE_ID=$(jq -n --arg issuer "$ISSUER_ID" '{
    name: "acme-server", issuer_id: $issuer, validity_period_seconds: 2592000,
    allowed_dns_patterns: ["*.web.example.internal"],
    allowed_signature_algorithms: ["ecdsa_with_sha256"],
    key_usage: {critical: true, values: ["digital_signature"]},
    extended_key_usage: {values: ["server_auth"]},
    basic_constraints: {critical: true, ca: false},
    subject_key_identifier: true, authority_key_identifier: true
  }' | api POST /certificate-profiles -d @- | jq -r .id)
cat >> /etc/anopki/anopki.env <<EOF
ANOPKI_ACME_IDENTITY_ID=$ACME_IDENTITY_ID
ANOPKI_ACME_ISSUER_ID=$ISSUER_ID
ANOPKI_ACME_PROFILE_ID=$ACME_PROFILE_ID
ANOPKI_ACME_DEFAULT_VALIDITY=720h
ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES=10.20.0.0/16
ANOPKI_TRUSTED_PROXIES=127.0.0.1/32
EOF
systemctl restart anopki
curl -sS --retry 10 --retry-connrefused --retry-delay 1 --fail-with-body "$BASE/readyz"
```

On a web server, copy `root.crt` there and run the client. `/var/www/html` is the
directory that the server publishes on port 80:

```text
REQUESTS_CA_BUNDLE=/etc/ssl/anopki-root.crt certbot certonly --webroot -w /var/www/html \
  --server https://pki.example.internal/acme/directory \
  -m ops@example.internal --agree-tos --no-eff-email -d app-01.web.example.internal
```

Certbot needs `REQUESTS_CA_BUNDLE` for `certbot renew` too, so set it in the
service or cron job that runs it. Lego uses `LEGO_CA_CERTIFICATES` instead. An
email address is required.

If a client waits and then fails, the service could not fetch the challenge. Check
DNS, port 80, and the allowed ranges. A `Bad Request` at the start usually means
that the profile does not allow the name.

## Release Candidate Checklist

Run this on a clean host with the exact release candidate files. Record the
version, the SHA-256 of both archives, the date, and the result of each line.

- [ ] Step 2: the signature and both checksums verify. `anopki-service` and
      `anopki-core` come from the same release.
- [ ] Step 5: `systemctl status anopki` is active, `/readyz` returns 200, and
      `/version` shows the candidate version and `file_keys: true`.
- [ ] Refusal: with `ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION=yes`, the service does
      not start. With the line removed, `POST /issuers` for a key file returns 400.
- [ ] Refusal: with `chmod 640` on the intermediate key, `/readyz` returns 503.
      With `chmod 600`, it returns 200 again.
- [ ] Step 6: after it is disabled, the bootstrap token gets 401.
- [ ] Steps 7 and 8: the first certificate verifies against the root.
- [ ] Step 9: the renewed certificate verifies, and the old one is still valid.
- [ ] Step 10: the CRL verifies, and OCSP answers `revoked` and `good`.
- [ ] `GET /audit-events/integrity` reports `"valid": true`.
- [ ] Restart the host. The service starts by itself and `/readyz` returns 200.
- [ ] Steps 11 and 12: the restored copy passes every check.
- [ ] Step 13: the upgrade from the previous supported version passes. For 1.0.0
      there is none, so use an earlier candidate build.
- [ ] Step 14: the rollback restores the old version, and the missing changes are
      listed.
- [ ] Step 15: Certbot gets and renews a certificate. A name outside the profile
      is refused, and so is a server outside the allowed ranges.
