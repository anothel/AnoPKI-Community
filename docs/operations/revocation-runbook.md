# Revocation Runbook

## Reasons

Use these exact values for `reason`:

- `key_compromise`
- `ca_compromise`
- `affiliation_changed`
- `superseded`
- `cessation_of_operation`
- `privilege_withdrawn`
- `unspecified`

## Procedure

1. Confirm certificate ID, owner, issuer, serial, and blast radius.
2. Pick revocation reason.
3. Revoke certificate.
4. Publish CRL if issuer distribution requires it.
5. Test OCSP response for affected serial.
6. Start replacement issuance when service must continue.
7. Record incident link and follow-up action.

The [Linux single-server runbook](../runbooks/linux-single-server.md#10-revoke-and-publish-status) has the API calls.

## References

- [Incident response](../runbooks/incident-response.md)
- [Revocation flow](../architecture/revocation-flow.md)

