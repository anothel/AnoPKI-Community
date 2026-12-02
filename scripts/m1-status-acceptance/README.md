# PKI-STATUS-17 Community CRL and OCSP acceptance harness

This implements the independent evidence checks and offline preflight for
Community/OpenSSL at base `233dd24cf5191bc5a799e5b5e5c160ad188f220b`.
[Owner approval 12795](https://anothel.atlassian.net/browse/PKI-17?focusedCommentId=12795)
covers offline preparation. The case design follows
[05 submission 12787](https://anothel.atlassian.net/browse/PKI-17?focusedCommentId=12787)
and the [acceptance packet](https://anothel.atlassian.net/wiki/spaces/AnoPKI/pages/2228228).
Tracking is in [GitHub #38](https://github.com/anothel/AnoPKI-Community/issues/38),
[PKI-17](https://anothel.atlassian.net/browse/PKI-17),
[PKI-16](https://anothel.atlassian.net/browse/PKI-16), and
[PKI-24](https://anothel.atlassian.net/browse/PKI-24).

## Offline preflight

Use Python 3.11+ and the existing local OpenSSL 3 executable.

```sh
python3 -B scripts/m1-status-acceptance/test_preflight.py -v
python3 -B scripts/m1-status-acceptance/run.py --live
```

The second command must exit 2 and report `NOT_RUN` for all actual cases.
The entry point blocks execution before artifact, executable, service, or
environment discovery. An argument, approval reference, or environment flag
cannot unlock this revision. The independent checks in `run.py` are
importable for use by a separately authorized evidence collector.

Synthetic inputs use hand-built DER and exercise the field, publication and
failure checks with a substitute for signature verification. The suite also
calls the real OpenSSL verification command on the public P-256/SHA-256
`sample` vector from RFC 6979 Appendix A.2.5. It requires rejection with a
different valid public key and altered data. It checks that the unsigned
synthetic issuer, CRL and OCSP artifacts fail real verification and parses the
repository's existing curated OCSP request. The suite performs no signing
or key generation. [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html#appendix-A.2.5)

**Signed fixture coverage is on hold.** The approved checkout has no
provenance-verified, previously signed P-256 CA, CRL and direct-issuer OCSP
fixture set compatible with this profile. The RFC vector exercises the
signature primitive. Full-artifact positive cases use placeholder
signatures and a test substitute for verification. Unmocked positive and
negative coverage against a complete signed fixture set requires separate
approval for immutable fixture bytes, their provenance and reuse rights,
and their placement in the tests.

## Independent checks

- Build the `IssuerRegistry` with independent `IssuerPin` records for
  S1/A, S6/B and S7/C and the separately captured certificates. Each pin
  carries the issuer ID, approved distribution point, certificate DER and
  SPKI SHA-256 digests, and raw SKI. The registry checks the certificate's
  validity, CA/key usage and self-signature. It requires distinct issuer
  IDs, distribution points and public keys, and the same DN for all three.
  A and C must share an SKI that differs from B's. Use the independent
  fixture pin to select the expected scope before inspecting an artifact.
  The publication, failure and OCSP exchange checks resolve the issuer from
  that scope through the registry.
- `verify_crl` checks the raw issuer name and signature over the exact
  `TBSCertList` bytes using the pinned issuer key. It reads the original
  extension OIDs, rejects duplicates, and requires exactly one noncritical
  AKI whose complete DER value is a sequence containing only a nonempty
  `[0] keyIdentifier`. The bytes must match the issuer's raw SKI. It also
  checks the signed CRL number, observed validity, and exact revoked serials,
  dates, and reasons, including the empty-set control.
- `verify_ocsp_exchange` checks HTTP status and media type alongside the DER
  request and response. `verify_ocsp` recomputes the CertID issuer hashes from
  the DER subject and public-key BIT STRING, and matches the hash algorithm,
  both hashes, and the expected serial in the request and single response.
  It verifies the response nonce, responder ID, exact embedded issuer,
  signature over the original `ResponseData`, status, revocation details,
  and the service's one-hour freshness window. Supply independently
  captured, timezone-aware request start and response receipt times. Both
  `thisUpdate` and `producedAt` must fall between request start minus five
  seconds and receipt plus five seconds, with the existing status validity
  and issuer validity checks. This rejects old but still-valid responses
  without a nonce. A replay within the timing window is still possible
  without a nonce. The distribution point is part of the captured case
  scope. The OCSP wire response binds the issuer via CertID and signature.
  SHA-1 is supported for CertID and responder identification. Signatures
  use ECDSA/SHA-256.
- `verify_publication` requires an independently selected issuer and
  distribution point, HTTP 201, an exact POST/GET/committed artifact match,
  one new publication and its scoped success audit, and the next number
  starting at 1. Feed independently read SQL rows, the actual GET request
  scope, and a raw tuple of scoped `crl.published` resource IDs into
  `Snapshot`. Keep one entry for every observed audit event, including
  duplicates. Comparison is order-independent and requires exactly one
  event per distinct publication ID. A collector that cannot preserve
  multiplicity leaves the case `INCONCLUSIVE`. The distribution point is
  publication metadata in this API. The signed CRL proves issuer, key and
  content binding.
- `verify_failure` first verifies the prior published CRL and requires the
  failed response to expose no artifact and leave independent publication,
  readback and audit observations unchanged. S8 needs sign-stage key mismatch
  evidence. S9 needs a reached insert failure and the independently verified
  uncommitted signer output for the expected next number. Missing stage or
  signer-output evidence is `INCONCLUSIVE`. A successful check yields
  `PREDICATE_PASS`. `verify_failure_case` requires subsequent independently
  verified publication at the next number, request-correlated signed
  good/revoked/unknown OCSP after the recovery publication, and independently
  verified cleanup before awarding case-level `PASS`. Missing recovery
  or cleanup evidence is `INCONCLUSIVE`. Invalid evidence or failed cleanup
  raises a verification error. Supply the cleanup disposition from the
  approved collector and its independent receipt. `verify_ocsp_failure`
  requires an HTTP error without a status artifact, including a signed
  `unknown`.

The oracle is specific to the fresh, self-signed P-256 CA fixture and direct
issuer OCSP signer. It checks raw DER independently of AnoPKI's Core CLI,
service status JSON, and database parser. Its signature check invokes only
`openssl dgst -verify` on an explicit public key. Unexpected formats fail
closed. Legacy and delegated-responder cases require their own reviewed input
contracts.

## Prerequisites for a separately approved qualification

Obtain owner approval for the exact commit, runner, time and access, private
evidence custody and retention, and qualified independent review. Confirm
PKI-16 fixture governance and PKI-24 issuer policy first. Review the collector,
fault-stage observations, and cleanup plan before enabling any actual entry
point in a subsequent change. Record the exact toolchain and digests of the
harness, Community/OpenSSL Release Core, service, OpenSSL, and retained
evidence.

Use a dedicated Linux loopback runner, disposable SQLite and scratch storage,
fresh keys and scoped operator/write/read API keys. Use the PKI-16 public
[fixture contract](../m1-acceptance/README.md) without reusing its key or
database state. Verify the service commit and owning listener before sending
credentials. Disable the outbox, expiration scanner, and ACME bootstrap.
Keep the environment free of external routes and service credentials.

| Case | Evidence needed from the approved collector |
| --- | --- |
| S1-real | Verify the custom-SKI CA before registering it. Use the issuer-scoped profile and the enrollment, approval and issuance APIs to create a target and an unaffected control. Capture signed OCSP good before revocation. After revoking the target as superseded, record its persisted serial, time and reason. Compare the signed CRL after `POST /crls` with the scoped `GET /issuers/{id}/crl?distribution_point=…` and SQL readback. Verify signed revoked, unaffected good, and an independently confirmed unissued serial as signed unknown. |
| S6 | Provision a same-DN issuer with a different key and SKI. Verify each issuer's CRL, publication sequence, and good/revoked/unknown OCSP against its own scope. Require cross-verification against the other key to fail. |
| S7 | Use the third issuer with the first issuer's DN and SKI and a different key, issuer ID and distribution point. Repeat the independent scoped verification and cross-key rejection. Track a cross-serial collision only if the genuine fixture produces one. |
| S8 | Obtain specific approval for a wrong-signer scenario. Observe rejection at the intended signing stage after a valid prior publication, with no new artifact or audit. An early admission rejection leaves the sign-stage case unproven. Verify the previous publication and subsequent recovery. |
| S9 | Obtain specific approval for a narrowly scoped publication-insert fault and the means to observe genuine signing before the failure. Verify no phantom publication or success audit, read back the valid previous artifact once the store is reachable, and verify a new scoped publication and fresh signed OCSP after recovery. |
| S-LEGACY | Requires separate owner approval of the legacy inventory, fixture seeding and continuity oracle. |

The collector must build expectations from the approved fixture plan, request
times and independent lifecycle/SQL observations. Keep raw materials in the
isolated lab and report only the approved hashes, times, case statuses,
sanitized results and cleanup receipts. Remove only owned disposable state
after stopping and reaping owned processes. Report missing prerequisites as
`NOT_RUN`, an unobservable fault stage as `INCONCLUSIVE`, and an unexpected
outcome or cleanup failure as `FAIL` with the affected case held.

Actual S1-real, S6–S9, legacy, and M1 acceptance remain `NOT_RUN`.
**EXTERNAL_RELEASE_NOT_AUTHORIZED**
