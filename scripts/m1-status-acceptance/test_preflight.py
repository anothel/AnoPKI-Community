# SPDX-License-Identifier: MPL-2.0

"""Offline preflight. Synthetic DER signatures are placeholders."""

import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha1, sha256
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import run


NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
STARTED = NOW - timedelta(seconds=10)
ISSUED = NOW - timedelta(seconds=5)
EXPIRES = ISSUED + timedelta(hours=1)
REVOKED = NOW - timedelta(minutes=2)
NONCE = bytes(range(16))
SKI = bytes.fromhex("1a30bc5049")
ALGORITHM = bytes.fromhex("300a06082a8648ce3d040302")
SPKI_ALGORITHM = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
KEY = bytes.fromhex(
    "04"
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
)
OTHER_KEY = bytes.fromhex(
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
# Negate the RFC vector's public point for a third distinct P-256 key.
P256_PRIME = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
THIRD_KEY = KEY[:33] + (P256_PRIME - int.from_bytes(KEY[33:], "big")).to_bytes(32, "big")
SIGNATURE = bytes.fromhex("3006020101020101")
AKI = "551d23"
SKI_OID = "551d0e"
NUMBER = "551d14"
REASON = "551d15"
OCSP_BASIC = "2b0601050507300101"
OCSP_NONCE = "2b0601050507300102"
SHA1 = "2b0e03021a"
SHA256 = "608648016503040201"


def tlv(tag, value):
    length = len(value)
    encoded_length = length.to_bytes(max(1, (length.bit_length() + 7) // 8), "big")
    if length >= 128:
        encoded_length = bytes([0x80 | len(encoded_length)]) + encoded_length
    return bytes([tag]) + encoded_length + value


def seq(*values):
    return tlv(0x30, b"".join(values))


def number(value, tag=2):
    return tlv(tag, value.to_bytes((value.bit_length() + 8) // 8, "big"))


def extension(oid, value, critical=False):
    return seq(tlv(6, bytes.fromhex(oid)), b"\x01\x01\xff" if critical else b"", tlv(4, value))


def at(value, tag=0x18):
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return tlv(tag, value.strftime(fmt).encode("ascii"))


def dn(text=b"PKI-17"):
    return seq(tlv(0x31, seq(tlv(6, bytes.fromhex("550403")), tlv(0x0C, text))))


def spki(key):
    return seq(SPKI_ALGORITHM, tlv(3, b"\0" + key))


def signed(tbs, algorithm=ALGORITHM, signature=SIGNATURE, extra=b""):
    return seq(tbs, algorithm, tlv(3, b"\0" + signature), extra)


def certificate(*, key=KEY, name=None, ski=SKI, extensions=None):
    name = dn() if name is None else name
    if extensions is None:
        extensions = [extension(SKI_OID, tlv(4, ski))]
    tbs = seq(
        tlv(0xA0, number(2)), number(5), ALGORITHM, name,
        seq(at(NOW - timedelta(days=1), 0x17), at(NOW + timedelta(days=1), 0x17)),
        name, spki(key), tlv(0xA3, seq(
            extension("551d13", seq(tlv(1, b"\xff")), critical=True),
            extension("551d0f", tlv(3, b"\x01\x06"), critical=True),
            *extensions,
        )),
    )
    return signed(tbs)


def crl(*, name=None, extensions=None, crl_number=2, serials=(7,), this_update=ISSUED,
        next_update=EXPIRES, outer_algorithm=ALGORITHM, ski=SKI):
    if extensions is None:
        extensions = [extension(NUMBER, number(crl_number)), extension(AKI, seq(tlv(0x80, ski)))]
    entries = [seq(number(serial), at(REVOKED), seq(extension(REASON, number(4, 0x0A))))
               for serial in serials]
    return signed(seq(
        number(1), ALGORITHM, dn() if name is None else name, at(this_update), at(next_update),
        seq(*entries) if entries else b"", tlv(0xA0, seq(*extensions)),
    ), algorithm=outer_algorithm)


def cert_id(serial=7, *, oid=SHA1, name_hash=None, key_hash=None, key=KEY):
    digest = {SHA1: sha1, SHA256: sha256}[oid]
    return seq(
        seq(tlv(6, bytes.fromhex(oid)), tlv(5, b"")),
        tlv(4, digest(dn()).digest() if name_hash is None else name_hash),
        tlv(4, digest(key).digest() if key_hash is None else key_hash),
        number(serial),
    )


def nonce_extensions(nonce, tag):
    return tlv(tag, seq(extension(OCSP_NONCE, tlv(4, nonce)))) if nonce is not None else b""


def request(*, identity=None, nonce=NONCE):
    return seq(seq(seq(seq(cert_id() if identity is None else identity)), nonce_extensions(nonce, 0xA2)))


def response(*, status="good", identity=None, nonce=NONCE, this_update=ISSUED,
             produced_at=NOW, next_update=EXPIRES, embedded=None, responder=None,
             reason=4, entries=1):
    status_der = {
        "good": tlv(0x80, b""),
        "revoked": tlv(0xA1, at(REVOKED) + tlv(0xA0, number(reason, 0x0A))),
        "unknown": tlv(0x82, b""),
    }[status]
    single = seq(
        cert_id() if identity is None else identity, status_der, at(this_update),
        b"" if next_update is None else tlv(0xA0, at(next_update)),
    )
    basic = signed(seq(
        tlv(0xA1, dn()) if responder is None else responder, at(produced_at),
        seq(*([single] * entries)), nonce_extensions(nonce, 0xA1),
    ), extra=tlv(0xA0, seq(certificate() if embedded is None else embedded)))
    return seq(number(0, 0x0A), tlv(0xA0, seq(tlv(6, bytes.fromhex(OCSP_BASIC)), tlv(4, basic))))


def load_issuer(data=None, ski=SKI):
    data = certificate() if data is None else data
    return run.verify_issuer(data, sha256(data).hexdigest(), ski, NOW)


def registry_inputs(*, skis=(SKI, b"other", SKI)):
    pins, certificates = {}, {}
    for label, key, ski in zip("ABC", (KEY, OTHER_KEY, THIRD_KEY), skis, strict=True):
        scope = run.Scope(f"issuer-{label}", f"distribution-{label}")
        certificates[label] = certificate(key=key, ski=ski)
        pins[label] = run.IssuerPin(scope, sha256(certificates[label]).hexdigest(),
                                  sha256(spki(key)).hexdigest(), ski)
    return pins, certificates


class GateTests(unittest.TestCase):
    def test_live_is_blocked_before_work_even_with_forged_approval(self):
        for args in ([], ["--live"], ["--live", "--authorized-runner", "--approval", "12795"]):
            with self.subTest(args=args):
                stdout = io.StringIO()
                with (patch("sys.stdout", stdout),
                      patch.object(run, "verify_signature", side_effect=AssertionError),
                      patch.object(run.subprocess, "Popen", side_effect=AssertionError)):
                    status = run.main(args)
                self.assertEqual(status, 2)
                report = json.loads(stdout.getvalue())
                self.assertEqual(report["live"], "NOT_RUN")
                self.assertEqual(set(report["cases"].values()), {"NOT_RUN"})

    def test_command_line_reports_no_live_credit(self):
        result = subprocess.run([sys.executable, "-B", str(Path(run.__file__)), "--live"],
                                capture_output=True, check=False, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["release"], "EXTERNAL_RELEASE_NOT_AUTHORIZED")
        self.assertEqual(result.stderr, b"")


class OpenSSLSignatureTests(unittest.TestCase):
    def test_rfc6979_p256_sha256_sample_signature(self):
        # RFC 6979 Appendix A.2.5, "sample", ECDSA P-256/SHA-256.
        r = int("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716", 16)
        s = int("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8", 16)
        self.assertTrue(run.verify_signature(spki(KEY), b"sample", seq(number(r), number(s))))
        self.assertFalse(run.verify_signature(spki(OTHER_KEY), b"sample", seq(number(r), number(s))))
        self.assertFalse(run.verify_signature(spki(KEY), b"Sample", seq(number(r), number(s))))

    def test_open_ssl_unavailable_fails_closed(self):
        with patch.object(run.shutil, "which", return_value=None):
            with self.assertRaisesRegex(run.VerificationError, "OpenSSL"):
                run.verify_signature(spki(KEY), b"sample", SIGNATURE)

    def test_repository_ocsp_request_vector(self):
        root = Path(__file__).resolve().parents[2]
        encoded = (root / "tests/fixtures/ocsp/curated-single-request.der.b64").read_bytes()
        identity, nonce = run.read_ocsp_request(base64.b64decode(encoded))
        self.assertEqual(identity, ("sha1", bytes.fromhex("84378ae02c8a13718b0efda0e3a283b0006a4265"),
                                    bytes.fromhex("d5dcea91c8d109ec61e84d07bea04fab0b720ac3"), 1001))
        self.assertIsNone(nonce)

    def test_unsigned_synthetic_artifacts_cannot_pass_real_verification(self):
        with self.assertRaisesRegex(run.VerificationError, "signature"):
            load_issuer()
        with patch.object(run, "verify_signature", return_value=True):
            issuer = load_issuer()
        expectation = run.CRLExpectation(2, ISSUED, EXPIRES, {7: (REVOKED, 4)})
        with self.assertRaisesRegex(run.VerificationError, "signature"):
            run.verify_crl(crl(), issuer, expectation, NOW)
        with self.assertRaisesRegex(run.VerificationError, "signature"):
            run.verify_ocsp(request(), response(), issuer, run.OCSPExpectation(7, "good", NONCE, STARTED, NOW))


class ArtifactTests(unittest.TestCase):
    """Substitute only signature verification for hand-built DER field tests."""

    def setUp(self):
        self.crypto = self.enterContext(patch.object(run, "verify_signature", return_value=True))
        self.issuer = load_issuer()
        self.expected = run.CRLExpectation(2, ISSUED, EXPIRES, {7: (REVOKED, 4)})

    def test_issuer_fixture_is_pinned_and_raw_ski_must_be_unique(self):
        with self.assertRaisesRegex(run.VerificationError, "digest"):
            run.verify_issuer(certificate(), "0" * 64, SKI, NOW)
        for extensions in ([], [extension(SKI_OID, tlv(4, b""))],
                           [extension(SKI_OID, tlv(4, SKI) + b"\0")],
                           [extension(SKI_OID, tlv(4, SKI))] * 2):
            with self.subTest(extensions=extensions), self.assertRaises(run.VerificationError):
                load_issuer(certificate(extensions=extensions))

    def test_named_ski_collision_requires_a_and_c(self):
        pins, certificates = registry_inputs()
        registry = run.IssuerRegistry(pins, certificates, NOW)
        for label, key in zip("ABC", (KEY, OTHER_KEY, THIRD_KEY), strict=True):
            self.assertEqual(registry.resolve(pins[label].scope).spki, spki(key))
        for skis in ((b"other", SKI, SKI), (SKI, SKI, b"other")):
            with self.subTest(skis=skis), self.assertRaisesRegex(run.VerificationError, "A and C"):
                run.IssuerRegistry(*registry_inputs(skis=skis), NOW)

    def test_issuer_registry_checks_pins_and_distinct_scopes(self):
        pins, certificates = registry_inputs()
        for pin, message in (
            (replace(pins["A"], certificate_sha256="0" * 64), "digest"),
            (replace(pins["A"], spki_sha256=pins["C"].spki_sha256), "SPKI"),
            (replace(pins["A"], ski=b"wrong"), "SKI"),
            (replace(pins["A"], scope=pins["C"].scope), "distinct"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(run.VerificationError, message):
                run.IssuerRegistry(pins | {"A": pin}, certificates, NOW)
        with self.assertRaisesRegex(run.VerificationError, "distinct"):
            run.IssuerRegistry(pins | {"C": replace(pins["A"], scope=pins["C"].scope)},
                               certificates | {"C": certificates["A"]}, NOW)
        with self.assertRaisesRegex(run.VerificationError, "digest"):
            run.IssuerRegistry(pins, certificates | {"A": certificates["C"]}, NOW)

    def test_crl_binds_exact_signed_bytes_and_issuer_key(self):
        raw = crl()
        pem = b"-----BEGIN X509 CRL-----\n" + base64.encodebytes(raw) + b"-----END X509 CRL-----\n"
        self.assertEqual(run.verify_crl(pem, self.issuer, self.expected, NOW), sha256(raw).hexdigest())
        public_key, signed_bytes, signature = self.crypto.call_args.args
        self.assertEqual(public_key, spki(KEY))
        self.assertIn(signed_bytes, raw)
        self.assertEqual(signature, SIGNATURE)
        for malformed in (raw + b"\0", pem + pem, crl(name=dn(b"wrong")), crl(crl_number=3),
                          crl(serials=(7, 7)), crl(serials=(7, 8)), crl(serials=()),
                          crl(outer_algorithm=seq(tlv(6, b"\x2a\x03")))):
            with self.subTest(malformed=malformed), self.assertRaises(run.VerificationError):
                run.verify_crl(malformed, self.issuer, self.expected, NOW)

    def test_crl_raw_aki_shape_and_criticality(self):
        aki = extension(AKI, seq(tlv(0x80, SKI)))
        for values in ([], [aki, aki], [extension(AKI, seq())],
                       [extension(AKI, seq(tlv(0x80, b"")))],
                       [extension(AKI, seq(tlv(0x80, b"wrong")))],
                       [extension(AKI, tlv(0x80, SKI))],
                       [extension(AKI, seq(tlv(0x80, SKI), tlv(0x82, b"\1")))],
                       [extension(AKI, seq(tlv(0x80, SKI)) + b"\0")],
                       [extension(AKI, seq(tlv(0x80, SKI)), critical=True)]):
            with self.subTest(values=values), self.assertRaises(run.VerificationError):
                run.verify_crl(crl(extensions=[extension(NUMBER, number(2)), *values]),
                               self.issuer, self.expected, NOW)

    def test_crl_freshness(self):
        with self.assertRaisesRegex(run.VerificationError, "freshness"):
            run.verify_crl(crl(), self.issuer, self.expected, EXPIRES)
        with self.assertRaisesRegex(run.VerificationError, "freshness"):
            run.verify_crl(crl(), self.issuer, self.expected, ISSUED - timedelta(seconds=1))

    def test_crl_rejects_noncanonical_der_lengths_and_numbers(self):
        for raw in (b"\x30\x80" + crl(), b"\x30\x82\x00\x80" + b"x" * 128,
                    crl(extensions=[extension(AKI, seq(tlv(0x80, SKI))),
                                    extension(NUMBER, b"\x02\x02\x00\x02")])):
            with self.subTest(raw=raw), self.assertRaises(run.VerificationError):
                run.verify_crl(raw, self.issuer, self.expected, NOW)

    def test_ocsp_good_revoked_unknown_are_distinct_and_signed(self):
        for serial, status in ((7, "good"), (7, "revoked"), (99, "unknown")):
            with self.subTest(status=status):
                identity = cert_id(serial, oid=SHA256)
                expected = run.OCSPExpectation(serial, status, NONCE, STARTED, NOW,
                                               (REVOKED, 4) if status == "revoked" else None)
                raw = response(status=status, identity=identity)
                self.assertEqual(run.verify_ocsp(request(identity=identity), raw, self.issuer, expected),
                                 sha256(raw).hexdigest())
                self.assertEqual(self.crypto.call_args.args[0], spki(KEY))
        run.verify_ocsp(request(nonce=None), response(nonce=None), self.issuer,
                        run.OCSPExpectation(7, "good", None, STARTED, NOW))

    def test_ocsp_rejects_wrong_certid_even_when_request_and_response_agree(self):
        expected = run.OCSPExpectation(7, "good", NONCE, STARTED, NOW)
        for identity in (cert_id(8), cert_id(key=OTHER_KEY), cert_id(name_hash=b"x" * 20)):
            with self.subTest(identity=identity), self.assertRaisesRegex(run.VerificationError, "CertID"):
                run.verify_ocsp(request(identity=identity), response(identity=identity), self.issuer, expected)
        with self.assertRaisesRegex(run.VerificationError, "CertID"):
            run.verify_ocsp(request(), response(identity=cert_id(oid=SHA256)), self.issuer, expected)

    def test_ocsp_rejects_status_nonce_responder_or_freshness_mismatch(self):
        expected = run.OCSPExpectation(7, "good", NONCE, STARTED, NOW)
        for raw in (response(status="unknown"), response(nonce=b"different"), response(nonce=None),
                    response(embedded=certificate(key=OTHER_KEY)), response(responder=tlv(0xA1, dn(b"wrong"))),
                    response(produced_at=ISSUED - timedelta(seconds=1)),
                    response(produced_at=NOW + timedelta(seconds=6)), response(next_update=NOW),
                    response(next_update=None), response(entries=2), response() + b"\0",
                    seq(number(6, 0x0A))):
            with self.subTest(raw=raw), self.assertRaises(run.VerificationError):
                run.verify_ocsp(request(), raw, self.issuer, expected)
        with self.assertRaisesRegex(run.VerificationError, "revocation"):
            run.verify_ocsp(request(), response(status="revoked", reason=1), self.issuer,
                            run.OCSPExpectation(7, "revoked", NONCE, STARTED, NOW, (REVOKED, 4)))

    def test_request_freshness_rejects_stale_but_valid_no_nonce(self):
        old = NOW - timedelta(minutes=30)
        raw = response(nonce=None, this_update=old, produced_at=old + timedelta(seconds=1),
                       next_update=old + timedelta(hours=1))
        expected = run.OCSPExpectation(7, "good", None, STARTED, NOW)
        original = replace(expected, request_started_at=old, observed_at=old + timedelta(seconds=2))
        self.assertEqual(run.verify_ocsp(request(nonce=None), raw, self.issuer, original),
                         sha256(raw).hexdigest())
        with self.assertRaisesRegex(run.VerificationError, "freshness"):
            run.verify_ocsp(request(nonce=None), raw, self.issuer, expected)

    def test_request_freshness_boundaries(self):
        expected = run.OCSPExpectation(7, "good", None, STARTED, NOW)
        boundary = STARTED - timedelta(seconds=5)
        for issued in (ISSUED, boundary):
            raw = response(nonce=None, this_update=issued, produced_at=issued + timedelta(seconds=1),
                           next_update=issued + timedelta(hours=1))
            self.assertEqual(run.verify_ocsp(request(nonce=None), raw, self.issuer, expected),
                             sha256(raw).hexdigest())
        for issued, produced in ((boundary - timedelta(seconds=1), boundary),
                                 (ISSUED, NOW + timedelta(seconds=6))):
            raw = response(nonce=None, this_update=issued, produced_at=produced,
                           next_update=issued + timedelta(hours=1))
            with self.subTest(issued=issued, produced=produced), self.assertRaisesRegex(
                    run.VerificationError, "freshness"):
                run.verify_ocsp(request(nonce=None), raw, self.issuer, expected)
        for start, receipt in ((NOW + timedelta(seconds=1), NOW), (None, NOW),
                               (STARTED.replace(tzinfo=None), NOW), (STARTED, NOW.replace(tzinfo=None))):
            with self.subTest(start=start, receipt=receipt), self.assertRaisesRegex(
                    run.VerificationError, "observation times"):
                run.verify_ocsp(request(nonce=None), response(nonce=None), self.issuer,
                                replace(expected, request_started_at=start, observed_at=receipt))

    def test_ocsp_exchange_binds_issuer_and_distribution_point(self):
        pins, certificates = registry_inputs()
        registry = run.IssuerRegistry(pins, certificates, NOW)
        scope = pins["A"].scope
        expected = run.OCSPExpectation(7, "good", NONCE, STARTED, NOW)
        raw = response()
        exchange = run.OCSPExchange(scope, 200, "application/ocsp-response", request(), raw)
        self.assertEqual(run.verify_ocsp_exchange(exchange, scope, registry, expected), sha256(raw).hexdigest())
        for bad in (replace(exchange, http_status=502), replace(exchange, content_type="application/json"),
                    replace(exchange, scope=pins["C"].scope)):
            with self.subTest(bad=bad), self.assertRaises(run.VerificationError):
                run.verify_ocsp_exchange(bad, scope, registry, expected)
        for label, key in (("B", OTHER_KEY), ("C", THIRD_KEY)):
            other = pins[label].scope
            identity = cert_id(key=key)
            other_response = response(identity=identity, embedded=certificates[label])
            self.assertEqual(run.verify_ocsp_exchange(
                replace(exchange, scope=other, request_der=request(identity=identity), response_der=other_response),
                other, registry, expected,
            ), sha256(other_response).hexdigest())
            with self.assertRaisesRegex(run.VerificationError, "CertID"):
                run.verify_ocsp_exchange(replace(exchange, scope=other), other, registry, expected)
        swapped = run.Scope(scope.issuer_id, pins["C"].scope.distribution_point)
        with self.assertRaisesRegex(run.VerificationError, "distribution point"):
            run.verify_ocsp_exchange(replace(exchange, scope=swapped), swapped, registry, expected)


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.crypto = self.enterContext(patch.object(run, "verify_signature", return_value=True))
        self.pins, certificates = registry_inputs()
        self.registry = run.IssuerRegistry(self.pins, certificates, NOW)
        self.scope = self.pins["A"].scope
        self.first = run.Publication("p1", self.scope, 1, crl(crl_number=1, serials=()))
        self.second = run.Publication("p2", self.scope, 2, crl())
        self.before = run.Snapshot((self.first,), ("p1",), self.scope, 200, self.first.artifact)
        self.after = run.Snapshot((self.first, self.second), ("p1", "p2"), self.scope, 200, self.second.artifact)
        self.expected = run.CRLExpectation(2, ISSUED, EXPIRES, {7: (REVOKED, 4)})
        self.prior = run.CRLExpectation(1, ISSUED, EXPIRES, {})
        self.failure = run.FailureObservation(run.FailedAttempt(502, None, "key_mismatch"), "key_mismatch",
                                              self.scope, self.before, self.before, self.prior, self.expected, NOW)

    def verify_publication(self, post, observed):
        return run.verify_publication(201, post, self.scope, self.before, observed, self.registry,
                                      self.expected, NOW)

    def test_publication_must_match_post_get_and_committed_row(self):
        self.assertEqual(self.verify_publication(self.second, self.after), sha256(crl()).hexdigest())
        for post, observed in (
            (self.second, self.before),
            (self.second, replace(self.after, audit_ids=("p1",))),
            (self.second, replace(self.after, artifact=self.first.artifact)),
            (self.second, replace(self.after, readback_scope=self.pins["C"].scope)),
            (replace(self.second, scope=self.pins["C"].scope), self.after),
        ):
            with self.subTest(post=post, observed=observed), self.assertRaises(run.VerificationError):
                self.verify_publication(post, observed)

    def test_first_publication_starts_scoped_number_at_one(self):
        for label, key in (("A", KEY), ("B", OTHER_KEY), ("C", THIRD_KEY)):
            with self.subTest(label=label):
                pin = self.pins[label]
                self.crypto.side_effect = lambda public_key, *_: public_key == spki(key)
                empty = run.Snapshot((), (), pin.scope, 404, None)
                raw = crl(crl_number=1, serials=(), ski=pin.ski)
                first = replace(self.first, scope=pin.scope, artifact=raw)
                observed = run.Snapshot((first,), ("p1",), pin.scope, 200, raw)
                self.assertEqual(run.verify_publication(201, first, pin.scope, empty, observed,
                                                        self.registry, self.prior, NOW), sha256(raw).hexdigest())

    def test_consistently_mislabeled_publication_and_failure_are_rejected(self):
        self.crypto.side_effect = lambda public_key, *_: public_key == spki(KEY)
        for scope, message in (
            (self.pins["B"].scope, "AKI"),
            (self.pins["C"].scope, "signature"),
            (run.Scope("issuer-A", "distribution-C"), "distribution point"),
            (run.Scope("unregistered", "distribution-A"), "issuer ID"),
        ):
            with self.subTest(scope=scope):
                first = replace(self.first, scope=scope)
                old = replace(self.before, rows=(first,), readback_scope=scope)
                empty = run.Snapshot((), (), scope, 404, None)
                with self.assertRaisesRegex(run.VerificationError, message):
                    run.verify_publication(201, first, scope, empty, old, self.registry, self.prior, NOW)
                with self.assertRaisesRegex(run.VerificationError, message):
                    run.verify_failure(replace(self.failure, scope=scope, before=old, after=old), self.registry)

    def test_audit_multiplicity_rejects_duplicate_or_missing_events(self):
        self.assertEqual(self.verify_publication(self.second, self.after), sha256(crl()).hexdigest())
        reverse = replace(self.after, audit_ids=("p2", "p1"))
        self.assertEqual(self.verify_publication(self.second, reverse), sha256(crl()).hexdigest())
        for audit_ids in (("p1", "p1", "p2"), ("p1", "p2", "p2"), ("p1", "p1"), ("p1",),
                          ("p1", "p2", "foreign"), frozenset({"p1", "p2"})):
            with self.subTest(audit_ids=audit_ids), self.assertRaisesRegex(run.VerificationError, "audit"):
                self.verify_publication(self.second, replace(self.after, audit_ids=audit_ids))
        with self.assertRaisesRegex(run.VerificationError, "duplicate publication ID"):
            duplicate_id = replace(self.second, publication_id="p1")
            duplicate_rows = replace(self.after, rows=(self.first, duplicate_id), audit_ids=("p1", "p1"))
            self.verify_publication(duplicate_id, duplicate_rows)

    def test_failed_publication_rejects_duplicate_prior_audit(self):
        self.assertEqual(run.verify_failure(self.failure, self.registry), "PREDICATE_PASS")
        duplicate = replace(self.before, audit_ids=("p1", "p1"))
        for before in (self.before, duplicate):
            with self.subTest(before=before), self.assertRaisesRegex(run.VerificationError, "audit"):
                run.verify_failure(replace(self.failure, before=before, after=duplicate), self.registry)

    def test_failed_publication_ignores_audit_and_row_order(self):
        before = self.after
        reordered = replace(before, rows=before.rows[::-1], audit_ids=before.audit_ids[::-1])
        checked = replace(self.failure, before=before, after=reordered, prior=self.expected,
                          expected=replace(self.expected, number=3))
        self.assertEqual(run.verify_failure(checked, self.registry), "PREDICATE_PASS")

    def test_negative_stages_require_no_phantom_and_independent_recovery(self):
        next_issued = NOW + timedelta(seconds=10)
        next_expiry = next_issued + timedelta(hours=1)
        recovered = replace(self.second, artifact=crl(this_update=next_issued, next_update=next_expiry))
        recovered_at = next_issued + timedelta(seconds=1)
        snapshot = replace(self.after, rows=(self.first, recovered), artifact=recovered.artifact)
        exchanges = []
        for serial, status in ((7, "revoked"), (8, "good"), (99, "unknown")):
            identity = cert_id(serial)
            request_at = recovered_at + timedelta(seconds=1)
            receipt = request_at + timedelta(seconds=1)
            raw = response(status=status, identity=identity, this_update=request_at, produced_at=receipt,
                           next_update=request_at + timedelta(hours=1))
            exchange = run.OCSPExchange(self.scope, 200, "application/ocsp-response",
                                        request(identity=identity), raw)
            expected = run.OCSPExpectation(serial, status, NONCE, request_at, receipt,
                                           (REVOKED, 4) if status == "revoked" else None)
            exchanges.append((exchange, expected))
        recovery = run.RecoveryObservation(201, recovered, snapshot,
                                          replace(self.expected, this_update=next_issued, next_update=next_expiry),
                                          recovered_at, tuple(exchanges))

        for attempt in (self.failure.attempt, run.FailedAttempt(500, None, "publication_insert", crl())):
            with self.subTest(stage=attempt.observed_stage):
                failure = replace(self.failure, attempt=attempt, stage=attempt.observed_stage)
                self.assertEqual(run.verify_failure(failure, self.registry), "PREDICATE_PASS")
                self.assertEqual(run.verify_failure_case(failure, self.registry), "INCONCLUSIVE")
                self.assertEqual(run.verify_failure_case(failure, self.registry, recovery), "INCONCLUSIVE")
                self.assertEqual(run.verify_failure_case(
                    failure, self.registry, replace(recovery, ocsp=recovery.ocsp[:2]), cleanup_verified=True,
                ), "INCONCLUSIVE")
                self.assertEqual(run.verify_failure_case(
                    failure, self.registry, recovery, cleanup_verified=True,
                ), "PASS")
                with self.assertRaisesRegex(run.VerificationError, "cleanup"):
                    run.verify_failure_case(failure, self.registry, recovery, cleanup_verified=False)
                with self.assertRaisesRegex(run.VerificationError, "changed"):
                    run.verify_failure(replace(failure, after=self.after), self.registry)
                with self.assertRaisesRegex(run.VerificationError, "after recovery publication"):
                    exchange, expected = exchanges[0]
                    early = replace(recovery, ocsp=((exchange, replace(expected, request_started_at=STARTED)),
                                                    *recovery.ocsp[1:]))
                    run.verify_failure_case(failure, self.registry, early, cleanup_verified=True)
                with self.assertRaisesRegex(run.VerificationError, "readback|GET"):
                    wrong = replace(recovery, snapshot=replace(recovery.snapshot, artifact=self.first.artifact))
                    run.verify_failure_case(failure, self.registry, wrong, cleanup_verified=True)

    def test_missing_stage_is_inconclusive_and_success_artifact_is_failure(self):
        for stage in (None, "admission"):
            attempt = run.FailedAttempt(400, None, stage)
            self.assertEqual(run.verify_failure(replace(self.failure, attempt=attempt), self.registry),
                             "INCONCLUSIVE")
        for attempt in (run.FailedAttempt(200, None, "key_mismatch"),
                        run.FailedAttempt(502, crl(), "key_mismatch")):
            with self.subTest(attempt=attempt), self.assertRaisesRegex(run.VerificationError, "successful"):
                run.verify_failure(replace(self.failure, attempt=attempt), self.registry)
        missing_signed = run.FailedAttempt(500, None, "publication_insert")
        self.assertEqual(run.verify_failure(replace(self.failure, attempt=missing_signed, stage="publication_insert"),
                                            self.registry), "INCONCLUSIVE")

    def test_ocsp_outage_is_not_a_signed_unknown_or_good(self):
        run.verify_ocsp_failure(502, "application/json", None)
        for args in ((200, "application/ocsp-response", response(status="unknown")),
                     (502, "application/ocsp-response", None),
                     (500, "application/json", response())):
            with self.subTest(args=args), self.assertRaises(run.VerificationError):
                run.verify_ocsp_failure(*args)


if __name__ == "__main__":
    unittest.main()
