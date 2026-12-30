# Bootstrap API Key Runbook

Bootstrap keys exist only to create durable operator-scoped API keys. Disable
the bootstrap key, then remove it from runtime config, after operator keys are
created.

## Provision First Operator

1. Generate two secrets outside the repository:
   - `ANOPKI_API_KEY_PEPPER`: long random secret.
   - `ANOPKI_BOOTSTRAP_API_KEY`: one-time operator bootstrap token, at
     least 32 characters.
2. Start one service node with:

```powershell
$env:ANOPKI_ENV = "production"
$env:ANOPKI_AUTH_MODE = "api_key"
$env:ANOPKI_API_KEY_PEPPER = "<32+ chars random secret>"
$env:ANOPKI_BOOTSTRAP_API_KEY = "<one-time bootstrap token>"
$env:ANOPKI_BOOTSTRAP_API_KEY_NAME = "bootstrap"
$env:ANOPKI_BOOTSTRAP_API_KEY_ACTOR = "ops-bootstrap"
```

3. Verify readiness:

```powershell
curl.exe http://localhost:8080/readyz
```

4. Create a named operator key:

```powershell
curl.exe -X POST http://localhost:8080/api-keys `
  -H "Authorization: Bearer <one-time bootstrap token>" `
  -H "Content-Type: application/json" `
  -d '{"name":"ops-admin-1","actor":"ops-admin-1","scopes":["operator"]}'
```

5. Store the returned token in the secret manager. The token is returned once.

## Remove Bootstrap Access

1. With the new operator key, find the bootstrap key in `GET /api-keys` and call
   `POST /api-keys/{id}/disable`.
2. Remove `ANOPKI_BOOTSTRAP_API_KEY` from runtime config. If it stays, the next
   start can fail or create the key again.
3. Restart every service node.
4. Verify that the bootstrap token gets HTTP 401.
5. Keep `ANOPKI_API_KEY_PEPPER` unchanged. Changing it before rotating
   existing keys can break HMAC-hashed key lookup.

Removing the setting alone does not revoke access. The database keeps the key, and
its token keeps full operator access until you disable it.

## Rotate Operator Key

Use an existing operator key:

```powershell
curl.exe -X POST http://localhost:8080/api-keys/<old-key-id>/rotate `
  -H "Authorization: Bearer <operator token>"
```

The old key is disabled and the replacement token is returned once. Update the
secret manager and dependent clients immediately.

## Disable Operator Key

```powershell
curl.exe -X POST http://localhost:8080/api-keys/<key-id>/disable `
  -H "Authorization: Bearer <operator token>"
```

Disabling is irreversible through current APIs. Create or rotate a replacement
instead of expecting to re-enable the same key.

## Expiry Guidance

- Use short expiry for break-glass and automation keys where rotation is
  operationally ready.
- Keep at least two active operator keys held by separate trusted operators.
- Review `last_used_at` and `token_fingerprint` during access reviews.
