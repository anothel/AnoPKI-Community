#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

"""Independent DER and publication evidence checks for PKI-STATUS-17."""

import base64
import binascii
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import new as digest_for, sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import MappingProxyType


BASE = "233dd24cf5191bc5a799e5b5e5c160ad188f220b"
CASES = ("S1-real", "S6", "S7", "S8", "S9", "S-LEGACY")
SKI = bytes.fromhex("551d0e")
AKI = bytes.fromhex("551d23")
CRL_NUMBER = bytes.fromhex("551d14")
CRL_REASON = bytes.fromhex("551d15")
BASIC_CONSTRAINTS = bytes.fromhex("551d13")
KEY_USAGE = bytes.fromhex("551d0f")
OCSP_BASIC = bytes.fromhex("2b0601050507300101")
OCSP_NONCE = bytes.fromhex("2b0601050507300102")
ECDSA_SHA256 = bytes.fromhex("300a06082a8648ce3d040302")
EC_P256 = bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107")
CERT_ID_HASHES = {
    bytes.fromhex("2b0e03021a"): "sha1",
    bytes.fromhex("608648016503040201"): "sha256",
    bytes.fromhex("608648016503040202"): "sha384",
    bytes.fromhex("608648016503040203"): "sha512",
}
OCSP_CLOCK_SKEW = timedelta(seconds=5)
OCSP_WINDOW = timedelta(hours=1)


class VerificationError(ValueError):
    """The artifact or observation failed an acceptance check."""


def require(condition, message):
    if not condition:
        raise VerificationError(message)


@dataclass(frozen=True)
class TLV:
    tag: int
    value: bytes
    encoded: bytes


class DER:
    """Read definite-length, single-octet tags used by the fixture profile."""

    def __init__(self, data):
        self.data = data
        self.offset = 0

    def peek(self):
        return self.data[self.offset] if self.offset < len(self.data) else None

    def take(self, tag=None):
        start = self.offset
        require(len(self.data) - start >= 2, "truncated DER header")
        actual, length = self.data[start:start + 2]
        require(actual & 0x1f != 0x1f and actual != 0, "unsupported DER tag")
        require(tag is None or tag == actual, "unexpected DER tag")
        begin = start + 2
        if length >= 128:
            size = length & 0x7f
            require(0 < size <= 4 and begin + size <= len(self.data), "invalid DER length")
            length = int.from_bytes(self.data[begin:begin + size], "big")
            require(self.data[begin] != 0 and length >= 128, "nonminimal DER length")
            begin += size
        end = begin + length
        require(end <= len(self.data), "truncated DER value")
        self.offset = end
        return TLV(actual, self.data[begin:end], self.data[start:end])

    def sequence(self):
        return DER(self.take(0x30).value)

    def finish(self):
        require(self.peek() is None, "trailing DER fields or bytes")


def one(data, tag):
    reader = DER(data)
    item = reader.take(tag)
    reader.finish()
    return item.value


def unsigned(item):
    value = item.value
    require(value and not value[0] & 0x80, "invalid unsigned DER integer")
    require(len(value) == 1 or value[0] or value[1] & 0x80, "nonminimal DER integer")
    return int.from_bytes(value, "big")


def whole_number(data, tag):
    reader = DER(data)
    value = unsigned(reader.take(tag))
    reader.finish()
    return value


def bit_string(item):
    value = item.value
    require(len(value) >= 2 and value[0] < 8, "invalid DER bit string")
    require(value[-1] & ((1 << value[0]) - 1) == 0, "nonzero DER bit string padding")
    return value[0], value[1:]


def aligned_bits(item):
    padding, value = bit_string(item)
    require(padding == 0, "unaligned key or signature")
    return value


def has_timezone(value):
    return isinstance(value, datetime) and value.utcoffset() is not None


def asn1_time(item, *, generalized_only=False):
    if item.tag == 0x17 and not generalized_only:
        require(re.fullmatch(rb"[0-9]{12}Z", item.value), "invalid UTCTime")
        year = b"19" if item.value[:2] >= b"50" else b"20"
        value = year + item.value
    else:
        require(item.tag == 0x18 and re.fullmatch(rb"[0-9]{14}Z", item.value),
                "invalid GeneralizedTime")
        value = item.value
    try:
        return datetime.strptime(value.decode("ascii"), "%Y%m%d%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise VerificationError("invalid calendar time in DER") from None


def extensions(encoded):
    reader = DER(one(encoded, 0x30))
    found = {}
    require(reader.peek() is not None, "empty DER extensions")
    while reader.peek() is not None:
        entry = reader.sequence()
        oid = entry.take(6).value
        require(oid and oid not in found, "empty or duplicate extension OID")
        critical = entry.peek() == 1
        if critical:
            require(entry.take(1).value == b"\xff", "invalid DER critical flag")
        found[oid] = (critical, entry.take(4).value)
        entry.finish()
    return found


def noncritical(ext, oid, name):
    require(oid in ext and not ext[oid][0], f"missing or critical {name} extension")
    return ext[oid][1]


def pem_or_der(data, label):
    if not data.startswith(b"-----"):
        return data
    begin = b"-----BEGIN " + label + b"-----"
    end = b"-----END " + label + b"-----"
    lines = data.splitlines()
    require(len(lines) >= 3 and lines[0] == begin and lines[-1] == end, "invalid PEM envelope")
    try:
        encoded = b"".join(lines[1:-1])
        decoded = base64.b64decode(encoded, validate=True)
    except binascii.Error:
        raise VerificationError("invalid PEM base64") from None
    require(base64.b64encode(decoded) == encoded, "noncanonical PEM base64")
    return decoded


def verify_signature(spki, signed_bytes, signature):
    """Verify ECDSA/SHA-256 over the original signed bytes using OpenSSL."""
    openssl = shutil.which("openssl")
    require(openssl is not None, "OpenSSL executable unavailable")
    with tempfile.TemporaryDirectory(prefix="pki-status-verify-") as work:
        public = Path(work) / "public.der"
        sig = Path(work) / "signature.der"
        public.write_bytes(spki)
        sig.write_bytes(signature)
        try:
            result = subprocess.run(
                [os.path.abspath(openssl), "dgst", "-sha256", "-keyform", "DER",
                 "-verify", str(public), "-signature", str(sig)],
                input=signed_bytes, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C", "OPENSSL_CONF": os.devnull}, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise VerificationError("OpenSSL verification unavailable") from None
    return result.returncode == 0 and result.stdout.strip() == b"Verified OK"


def signed_fields(reader):
    body = reader.take(0x30)
    require(reader.take(0x30).encoded == ECDSA_SHA256, "unexpected signature algorithm")
    signature = aligned_bits(reader.take(3))
    pair = DER(one(signature, 0x30))
    require(unsigned(pair.take(2)) > 0 and unsigned(pair.take(2)) > 0, "invalid ECDSA signature")
    pair.finish()
    return body, signature


@dataclass(frozen=True)
class Issuer:
    der: bytes
    subject: bytes
    spki: bytes
    key_bits: bytes
    ski: bytes
    not_before: datetime
    not_after: datetime

    def check_time(self, at):
        require(has_timezone(at) and self.not_before <= at < self.not_after,
                "issuer outside validity period")


def verify_issuer(data, expected_digest, expected_ski, observed_at):
    """Pin and independently verify the self-signed P-256 CA fixture."""
    der = pem_or_der(data, b"CERTIFICATE")
    require(sha256(der).hexdigest() == expected_digest, "issuer certificate digest differs")
    certificate = DER(one(der, 0x30))
    tbs, signature = signed_fields(certificate)
    certificate.finish()
    fields = DER(tbs.value)
    require(one(fields.take(0xa0).value, 2) == b"\x02", "issuer is not X.509 v3")
    require(unsigned(fields.take(2)) > 0, "issuer certificate serial must be positive")
    require(fields.take(0x30).encoded == ECDSA_SHA256, "issuer signature algorithms differ")
    issuer_name = fields.take(0x30).encoded
    validity = fields.sequence()
    not_before, not_after = asn1_time(validity.take()), asn1_time(validity.take())
    validity.finish()
    subject = fields.take(0x30).encoded
    require(subject == issuer_name and subject != b"\x30\x00", "CA fixture is not self-issued")
    spki = fields.take(0x30)
    key = DER(spki.value)
    require(key.take(0x30).encoded == EC_P256, "issuer key is not P-256")
    key_bits = aligned_bits(key.take(3))
    key.finish()
    require(len(key_bits) == 65 and key_bits[0] == 4, "unexpected issuer EC point encoding")
    ext = extensions(fields.take(0xa3).value)
    fields.finish()
    require(all(not critical or oid in (BASIC_CONSTRAINTS, KEY_USAGE)
                for oid, (critical, _) in ext.items()), "unexpected critical CA extension")
    require(ext.get(BASIC_CONSTRAINTS) == (True, b"\x30\x03\x01\x01\xff"),
            "fixture must be a CA with critical basic constraints")
    require(KEY_USAGE in ext and ext[KEY_USAGE][0], "fixture lacks critical issuer key usage")
    usage = DER(ext[KEY_USAGE][1])
    _, flags = bit_string(usage.take(3))
    usage.finish()
    require(flags[0] & 0x06 == 0x06, "fixture lacks certificate and CRL signing usage")
    ski = one(noncritical(ext, SKI, "SKI"), 4)
    require(ski and ski == expected_ski, "issuer raw SKI differs")
    issuer = Issuer(der, subject, spki.encoded, key_bits, ski, not_before, not_after)
    issuer.check_time(observed_at)
    require(verify_signature(issuer.spki, tbs.encoded, signature), "issuer self-signature failed")
    return issuer


@dataclass(frozen=True)
class CRLExpectation:
    number: int
    this_update: datetime
    next_update: datetime
    revocations: dict[int, tuple[datetime, int | None]]


def verify_crl(data, issuer, expected, observed_at):
    der = pem_or_der(data, b"X509 CRL")
    envelope = DER(one(der, 0x30))
    tbs, signature = signed_fields(envelope)
    envelope.finish()
    fields = DER(tbs.value)
    require(unsigned(fields.take(2)) == 1, "CRL must be v2")
    require(fields.take(0x30).encoded == ECDSA_SHA256, "CRL signature algorithms differ")
    require(fields.take(0x30).encoded == issuer.subject, "CRL issuer name differs")
    this_update, next_update = asn1_time(fields.take()), asn1_time(fields.take())
    issuer.check_time(observed_at)
    issuer.check_time(this_update)
    require(this_update <= observed_at < next_update, "CRL freshness failed")
    require((this_update, next_update) == (expected.this_update, expected.next_update),
            "CRL signed timestamps differ")
    revoked = {}
    if fields.peek() == 0x30:
        entries = fields.sequence()
        require(entries.peek() is not None, "empty CRL entries must be omitted")
        while entries.peek() is not None:
            entry = entries.sequence()
            serial = unsigned(entry.take(2))
            require(serial > 0 and serial not in revoked, "invalid or duplicate revoked serial")
            when = asn1_time(entry.take())
            require(when <= this_update, "CRL entry revocation is in the future")
            reason = None
            if entry.peek() is not None:
                ext = extensions(entry.take(0x30).encoded)
                require(ext.keys() == {CRL_REASON}, "unexpected CRL entry extensions")
                reason = whole_number(noncritical(ext, CRL_REASON, "CRL reason"), 0x0a)
            entry.finish()
            revoked[serial] = (when, reason)
    require(revoked == expected.revocations, "CRL revoked serials, reasons or timestamps differ")
    ext = extensions(fields.take(0xa0).value)
    fields.finish()
    require(ext.keys() == {AKI, CRL_NUMBER}, "expected exactly one AKI and one CRL number")
    raw_aki = one(noncritical(ext, AKI, "AKI"), 0x30)
    key_identifier = one(raw_aki, 0x80)
    require(key_identifier and key_identifier == issuer.ski, "CRL raw AKI differs from issuer raw SKI")
    value = whole_number(noncritical(ext, CRL_NUMBER, "CRL number"), 2)
    require(value > 0 and value == expected.number, "CRL signed number differs")
    require(verify_signature(issuer.spki, tbs.encoded, signature), "CRL signature failed")
    return sha256(der).hexdigest()


def read_cert_id(fields):
    cert_id = fields.sequence()
    algorithm = cert_id.sequence()
    oid = algorithm.take(6).value
    require(oid in CERT_ID_HASHES, "unsupported OCSP CertID digest")
    if algorithm.peek() is not None:
        require(algorithm.take(5).value == b"", "invalid OCSP CertID digest parameters")
    algorithm.finish()
    name_hash, key_hash = cert_id.take(4).value, cert_id.take(4).value
    serial = unsigned(cert_id.take(2))
    require(serial > 0, "invalid OCSP CertID serial")
    cert_id.finish()
    return CERT_ID_HASHES[oid], name_hash, key_hash, serial


def read_nonce(fields, tag):
    if fields.peek() != tag:
        return None
    ext = extensions(fields.take(tag).value)
    require(ext.keys() == {OCSP_NONCE}, "unexpected OCSP extensions")
    nonce = one(noncritical(ext, OCSP_NONCE, "OCSP nonce"), 4)
    require(1 <= len(nonce) <= 128, "invalid OCSP nonce length")
    return nonce


def read_ocsp_request(data):
    envelope = DER(one(data, 0x30))
    fields = envelope.sequence()
    envelope.finish()
    requests = fields.sequence()
    request = requests.sequence()
    identity = read_cert_id(request)
    request.finish()
    requests.finish()
    nonce = read_nonce(fields, 0xa2)
    fields.finish()
    return identity, nonce


@dataclass(frozen=True)
class OCSPExpectation:
    serial: int
    status: str
    nonce: bytes | None
    request_started_at: datetime
    observed_at: datetime
    revocation: tuple[datetime, int | None] | None = None


def verify_ocsp(request_der, response_der, issuer, expected):
    identity, nonce = read_ocsp_request(request_der)
    algorithm = identity[0]
    issuer_id = (algorithm, digest_for(algorithm, issuer.subject).digest(),
                 digest_for(algorithm, issuer.key_bits).digest(), expected.serial)
    require(identity == issuer_id, "request CertID differs from pinned issuer or expected serial")
    require(nonce == expected.nonce, "request nonce differs from fixture")
    envelope = DER(one(response_der, 0x30))
    require(unsigned(envelope.take(0x0a)) == 0, "OCSP response status is not successful")
    response = DER(one(envelope.take(0xa0).value, 0x30))
    envelope.finish()
    require(response.take(6).value == OCSP_BASIC, "OCSP response is not BasicOCSPResponse")
    basic = DER(one(response.take(4).value, 0x30))
    response.finish()
    tbs, signature = signed_fields(basic)
    # The direct-issuer profile embeds one copy of the signer certificate.
    require(one(basic.take(0xa0).value, 0x30) == issuer.der, "OCSP embedded signer differs")
    basic.finish()

    fields = DER(tbs.value)
    responder = fields.take()
    responder_matches = (
        (responder.tag == 0xa1 and responder.value == issuer.subject)
        or (responder.tag == 0xa2 and one(responder.value, 4) == digest_for("sha1", issuer.key_bits).digest())
    )
    require(responder_matches, "OCSP responder ID differs")
    produced = asn1_time(fields.take(), generalized_only=True)
    responses = fields.sequence()
    single = responses.sequence()
    responses.finish()
    require(read_cert_id(single) == identity, "response CertID differs from request")
    cert_status = single.take()
    if cert_status.tag == 0xa1:
        status = "revoked"
        revocation = DER(cert_status.value)
        when = asn1_time(revocation.take(), generalized_only=True)
        reason = None
        if revocation.peek() is not None:
            reason = whole_number(revocation.take(0xa0).value, 0x0a)
        revocation.finish()
        require(expected.revocation == (when, reason), "OCSP revocation time or reason differs")
    else:
        require(cert_status.tag in (0x80, 0x82) and not cert_status.value, "invalid OCSP CertStatus")
        status = "good" if cert_status.tag == 0x80 else "unknown"
        require(expected.revocation is None, "unexpected OCSP revocation expectation")
    require(status == expected.status, "OCSP certificate status differs")
    this_update = asn1_time(single.take(), generalized_only=True)
    validity = DER(single.take(0xa0).value)
    next_update = asn1_time(validity.take(), generalized_only=True)
    validity.finish()
    single.finish()
    require(read_nonce(fields, 0xa1) == nonce, "OCSP response nonce differs")
    fields.finish()
    start, now = expected.request_started_at, expected.observed_at
    require(has_timezone(start) and has_timezone(now) and start <= now,
            "invalid OCSP request and response observation times")
    issuer.check_time(now)
    issuer.check_time(this_update)
    issuer.check_time(produced)
    require(start - OCSP_CLOCK_SKEW <= this_update <= produced <= now + OCSP_CLOCK_SKEW
            and this_update <= now < next_update
            and produced < next_update and next_update - this_update == OCSP_WINDOW, "OCSP freshness failed")
    if status == "revoked":
        require(when <= this_update, "OCSP revocation is in the future")
    require(verify_signature(issuer.spki, tbs.encoded, signature), "OCSP response signature failed")
    return sha256(response_der).hexdigest()


@dataclass(frozen=True)
class Scope:
    issuer_id: str
    distribution_point: str


@dataclass(frozen=True)
class IssuerPin:
    scope: Scope
    certificate_sha256: str
    spki_sha256: str
    ski: bytes


class IssuerRegistry:
    """Verify the independent A/B/C pins against the captured certificates."""

    def __init__(self, pins, certificates, observed_at):
        require(pins.keys() == certificates.keys() == {"A", "B", "C"},
                "expected named issuer slots A (S1), B (S6) and C (S7)")
        scopes = [pins[label].scope for label in "ABC"]
        require(all(scope.issuer_id and scope.distribution_point for scope in scopes),
                "missing pinned issuer ID or distribution point")
        require(len({s.issuer_id for s in scopes}) == len({s.distribution_point for s in scopes}) == 3,
                "pinned issuers and distribution points must be distinct")

        issuers = {}
        for label in "ABC":
            pin = pins[label]
            issuer = verify_issuer(certificates[label], pin.certificate_sha256, pin.ski, observed_at)
            require(sha256(issuer.spki).hexdigest() == pin.spki_sha256, "issuer SPKI digest differs")
            issuers[label] = issuer
        a, b, c = (issuers[label] for label in "ABC")
        require(len({a.spki, b.spki, c.spki}) == 3, "issuer public keys must be distinct")
        require(a.subject == b.subject == c.subject, "expected the same DN for A, B and C")
        require(a.ski == c.ski != b.ski, "A and C must share an SKI distinct from B")
        self._by_id = MappingProxyType({
            pins[label].scope.issuer_id: (pins[label].scope.distribution_point, issuers[label])
            for label in "ABC"
        })

    def resolve(self, scope):
        entry = self._by_id.get(scope.issuer_id)
        require(entry is not None, "issuer ID is not pinned")
        distribution_point, issuer = entry
        require(scope.distribution_point == distribution_point, "distribution point differs from issuer pin")
        return issuer


@dataclass(frozen=True)
class OCSPExchange:
    scope: Scope
    http_status: int
    content_type: str
    request_der: bytes
    response_der: bytes


def media_type(content_type):
    return content_type.split(";", 1)[0].strip().lower()


def verify_ocsp_exchange(exchange, scope, registry, expected):
    issuer = registry.resolve(scope)
    require(exchange.scope == scope, "OCSP exchange scope differs")
    require(exchange.http_status == 200 and media_type(exchange.content_type) == "application/ocsp-response",
            "expected an HTTP 200 OCSP response")
    return verify_ocsp(exchange.request_der, exchange.response_der, issuer, expected)


@dataclass(frozen=True)
class Publication:
    publication_id: str
    scope: Scope
    number: int
    artifact: bytes


@dataclass(frozen=True)
class Snapshot:
    """Independent SQL rows/audit IDs and the matching issuer+DP GET response."""

    rows: tuple[Publication, ...]
    audit_ids: tuple[str, ...]
    readback_scope: Scope
    readback_status: int
    artifact: bytes | None

    def validate(self, scope):
        require(scope.issuer_id and scope.distribution_point, "missing publication scope")
        require(self.readback_scope == scope, "CRL GET readback scope differs")
        ordered = sorted(self.rows, key=lambda row: row.number)
        require(all(row.scope == scope and row.publication_id and row.artifact for row in ordered),
                "publication snapshot scope or artifact differs")
        require([row.number for row in ordered] == list(range(1, len(ordered) + 1)),
                "publication numbers are not consecutive in this scope")
        published = Counter(row.publication_id for row in ordered)
        require(len(published) == len(ordered), "duplicate publication ID")
        require(isinstance(self.audit_ids, tuple), "publication audit input must preserve event multiplicity")
        require(Counter(self.audit_ids) == published, "publication audit event multiplicity differs")
        if not ordered:
            require(self.readback_status == 404 and self.artifact is None, "unexpected initial CRL readback")
            return None
        latest = ordered[-1]
        require(self.readback_status == 200 and self.artifact == latest.artifact,
                "latest CRL GET differs from the committed artifact")
        return latest


def verify_publication(http_status, post, scope, before, after, registry, expected, observed_at):
    issuer = registry.resolve(scope)
    require(http_status == 201, "CRL publish did not return HTTP 201")
    require(post.scope == scope, "CRL POST publication scope differs")
    before.validate(scope)
    latest = after.validate(scope)
    require(latest == post, "CRL POST, GET and committed publication differ")
    require(set(after.rows) == set(before.rows) | {post} and len(after.rows) == len(before.rows) + 1,
            "CRL did not add exactly one publication in scope")
    require(post.number == expected.number, "CRL publication number differs")
    return verify_crl(post.artifact, issuer, expected, observed_at)


@dataclass(frozen=True)
class FailedAttempt:
    http_status: int
    returned_artifact: bytes | None
    observed_stage: str | None
    signed_candidate: bytes | None = None


@dataclass(frozen=True)
class FailureObservation:
    attempt: FailedAttempt
    stage: str
    scope: Scope
    before: Snapshot
    after: Snapshot
    prior: CRLExpectation
    expected: CRLExpectation
    observed_at: datetime


def verify_failure(failure, registry):
    """Verify the failure predicate, without awarding case-level credit."""
    issuer = registry.resolve(failure.scope)
    attempt, stage = failure.attempt, failure.stage
    before, after = failure.before, failure.after
    require(stage in ("key_mismatch", "publication_insert"), "unsupported failure stage")
    previous = before.validate(failure.scope)
    after.validate(failure.scope)
    require(previous is not None and previous.number == failure.prior.number, "prior publication is missing")
    verify_crl(previous.artifact, issuer, failure.prior, failure.observed_at)
    require(400 <= attempt.http_status < 600 and attempt.returned_artifact is None,
            "failed publication returned successful status or an artifact")
    require(set(before.rows) == set(after.rows) and Counter(before.audit_ids) == Counter(after.audit_ids)
            and before.readback_status == after.readback_status and before.artifact == after.artifact,
            "publication, audit or readback changed on failure")
    require(failure.expected.number == failure.prior.number + 1, "failed attempt expected the wrong scoped CRL number")
    if stage == "key_mismatch":
        require(attempt.signed_candidate is None, "wrong-key attempt returned signed output")
    if attempt.observed_stage != stage:
        return "INCONCLUSIVE"
    if stage == "publication_insert":
        require(attempt.http_status == 500, "publication failure did not return HTTP 500")
        if attempt.signed_candidate is None:
            return "INCONCLUSIVE"
        verify_crl(attempt.signed_candidate, issuer, failure.expected, failure.observed_at)
    else:
        require(attempt.http_status == 502, "wrong-key signing did not return HTTP 502")
    return "PREDICATE_PASS"


@dataclass(frozen=True)
class RecoveryObservation:
    http_status: int
    publication: Publication
    snapshot: Snapshot
    expected: CRLExpectation
    observed_at: datetime
    ocsp: tuple[tuple[OCSPExchange, OCSPExpectation], ...]


def verify_failure_case(failure, registry, recovery=None, *, cleanup_verified=None):
    """Require independently observed publication, OCSP and cleanup for a case verdict."""
    predicate = verify_failure(failure, registry)
    require(cleanup_verified is not False, "case cleanup failed")
    if predicate != "PREDICATE_PASS" or recovery is None:
        return "INCONCLUSIVE"

    recovered_crl = recovery.expected
    require(has_timezone(recovery.observed_at) and recovery.observed_at > failure.observed_at
            and has_timezone(recovered_crl.this_update)
            and recovered_crl.this_update > failure.observed_at, "recovery publication did not follow the failure")
    require(recovered_crl.number == failure.expected.number
            and recovered_crl.revocations == failure.expected.revocations,
            "recovery CRL number or expected revocations differ")
    verify_publication(recovery.http_status, recovery.publication, failure.scope, failure.after,
                       recovery.snapshot, registry, recovered_crl, recovery.observed_at)

    statuses, serials = set(), set()
    for exchange, expected in recovery.ocsp:
        require(expected.status in ("good", "revoked", "unknown") and expected.status not in statuses
                and expected.serial not in serials, "recovery OCSP statuses or serials are ambiguous")
        require(has_timezone(expected.request_started_at) and expected.request_started_at >= recovery.observed_at,
                "OCSP request was not made after recovery publication")
        require((expected.serial in recovered_crl.revocations) == (expected.status == "revoked")
                and expected.revocation == recovered_crl.revocations.get(expected.serial),
                "recovery OCSP expectation differs from scoped CRL revocations")
        verify_ocsp_exchange(exchange, failure.scope, registry, expected)
        statuses.add(expected.status)
        serials.add(expected.serial)
    if statuses != {"good", "revoked", "unknown"} or cleanup_verified is not True:
        return "INCONCLUSIVE"
    return "PASS"


def verify_ocsp_failure(http_status, content_type, returned_artifact):
    require(500 <= http_status < 600 and media_type(content_type) != "application/ocsp-response"
            and returned_artifact is None, "OCSP failure returned success or a status artifact")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args == ["--help"] or args == ["-h"]:
        print("PKI-STATUS-17 offline preparation. Live execution is blocked. Run test_preflight.py for offline tests.")
        return 0
    # No command-line or environment value grants execution authority in this revision.
    print(json.dumps({
        "task": "PKI-STATUS-17",
        "base": BASE,
        "live": "NOT_RUN",
        "cases": dict.fromkeys(CASES, "NOT_RUN"),
        "reason": "LIVE_EXECUTION_AUTHORIZATION_REQUIRED",
        "release": "EXTERNAL_RELEASE_NOT_AUTHORIZED",
    }, sort_keys=True))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
