# SPDX-License-Identifier: MPL-2.0
"""Linux PostgreSQL 16 recovery regression, for isolated test binaries only.

Requires Python 3.11+, psycopg2, OpenSSL 3 and PostgreSQL 16 tools on PATH.
Pass trusted binary paths, exact SHA256 pins, a service build stamp, and an
approval reference. No existing DB, external receiver, or issuer is used.
R1 and R3 each wait for the real five-minute lease. Run cases independently.
"""
import argparse
import contextlib
import ctypes
import datetime as dt
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
import traceback

import psycopg2

HOST = "127.0.0.1"
DNS = "recovery.example.test"
CASES = ("R1", "R2", "R3", "R4", "R5")


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def free_port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def wait_for(check, timeout=10):
    end = time.monotonic() + timeout
    while not check():
        if time.monotonic() > end:
            raise TimeoutError("condition timed out")
        time.sleep(0.025)


def stamp(hours):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Lab:
    def __init__(self, args, root, evidence):
        self.root, self.args, self.evidence = root, args, evidence
        self.env = dict(PATH=os.environ["PATH"], LC_ALL="C", HOME=str(root), TMPDIR=str(root))
        self.pgport = free_port()
        self.data = root / "data"
        self.password, self.op, self.pepper = (secrets.token_hex(32) for _ in range(3))
        self.processes, self.ports = {}, {}
        self.dsn = (f"host={HOST} port={self.pgport} dbname=recovery user=lab "
                    f"password={self.password} sslmode=disable connect_timeout=3")
        self.dp = f"http://{DNS}/issuer.crl"
        self.expected_stop = set()

    def note(self, **kwargs):
        self.evidence["events"].append(kwargs)

    def command(self, *args, rc=0, timeout=30, **kw):
        p = sp.run(args, cwd=self.root, env=self.env, text=True, capture_output=True,
                   timeout=timeout, **kw)
        if p.returncode != rc:
            raise RuntimeError(Path(args[0]).name + " failed")
        return p.stdout + p.stderr

    def openssl(self, *args, rc=0):
        return self.command("openssl", *args, rc=rc)

    def start_pg(self):
        self.command("pg_ctl", "-D", self.data, "-l", self.root / "server.log",
                     "-o", f"-c listen_addresses={HOST} -c unix_socket_directories='' -p {self.pgport}",
                     "-w", "-t", "20", "start")

    def stop_pg(self):
        self.command("pg_ctl", "-D", self.data, "-w", "-t", "20", "-m", "fast", "stop")
        assert not (self.data / "postmaster.pid").exists()

    def sql(self, sql, params=()):
        with contextlib.closing(psycopg2.connect(self.dsn)) as db:
            db.autocommit = True
            with db.cursor() as cursor:
                cursor.execute("SELECT current_database(),current_setting('data_directory'),"
                               "host(inet_server_addr()),inet_server_port(),current_setting('server_version_num')::int/10000")
                assert cursor.fetchone() == ("recovery", str(self.data), HOST, self.pgport, 16)
                cursor.execute(sql, params if params else None)
                return cursor.fetchall() if cursor.description else []

    def log_count(self, marker):
        return (self.root / "server.log").read_text().count(marker)

    def init(self):
        version = self.command("initdb", "--version").strip()
        assert re.search(r"PostgreSQL\) 16\.", version)
        pw = self.root / "pw"
        pw.write_text(self.password + "\n")
        self.command("initdb", "-D", self.data, "-U", "lab", "--pwfile", pw,
                     "--auth-host=scram-sha-256", "--auth-local=peer",
                     "--no-locale", "--encoding=UTF8", "--data-checksums")
        pw.unlink()
        self.start_pg()
        admin = self.dsn.replace("dbname=recovery", "dbname=postgres")
        with contextlib.closing(psycopg2.connect(admin)) as db:
            db.autocommit = True
            with db.cursor() as c:
                c.execute("SELECT current_setting('data_directory')")
                assert c.fetchone() == (str(self.data),)
                c.execute("CREATE DATABASE recovery")
        self.note(pg=self.sql("SELECT current_setting('server_version')")[0][0],
                  openssl=self.openssl("version").strip(), python=sys.version.split()[0])
        (self.root / "observer.json").write_text(json.dumps(
            dict(case=self.args.case, core=str(self.args.core), dns=DNS)))
        self.start("A")
        self.setup_fixtures()

    def start(self, node):
        assert node in ("A", "B") and node not in self.processes
        wrapper = self.root / node
        wrapper.write_text("#!" + sys.executable + " -I\n" +
                           Path(__file__).with_name("core_observer.py").read_text())
        wrapper.chmod(0o700)
        port = self.ports[node] = free_port()
        env = dict(self.env, ANOPKI_ADDR=f"{HOST}:{port}", ANOPKI_DB_DRIVER="pgx",
                   ANOPKI_DB_DSN=self.dsn + " application_name=lab" + node,
                   ANOPKI_CORE_BIN=str(wrapper), ANOPKI_AUTH_MODE="api_key",
                   ANOPKI_BOOTSTRAP_API_KEY=self.op, ANOPKI_API_KEY_PEPPER=self.pepper,
                   ANOPKI_OUTBOX_ENABLED="false", ANOPKI_EXPIRATION_SCAN_ENABLED="false")
        proc = self.processes[node] = sp.Popen([self.args.service], cwd=self.root, env=env,
                                              start_new_session=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        def ready():
            assert proc.poll() is None
            try:
                return self.api(node, "GET", "/readyz", public=True)["status"] == "ok"
            except ConnectionRefusedError:
                return False
        wait_for(ready)
        info = self.api(node, "GET", "/version", public=True)
        assert info["commit"] == self.args.commit
        assert info["backend"]["product_profile"] == "community-openssl"
        assert info["backend"]["fallback_enabled"] is False
        assert self.sql("SELECT count(*) FROM pg_stat_activity WHERE application_name=%s",
                        ("lab"+node,))[0][0] >= 1
        self.note(node=node, pid=proc.pid)

    def api(self, node, method, path, expected_status=200, data=None, *, raw=False, public=False, token=None):
        assert self.processes[node].poll() is None
        conn = http.client.HTTPConnection(HOST, self.ports[node], timeout=30)
        binary = isinstance(data, bytes)
        headers = {"Content-Type": "application/ocsp-request" if binary else "application/json"}
        if not public:
            headers["Authorization"] = "Bearer " + (token or self.op)
        try:
            conn.request(method, path, data if binary or data is None else json.dumps(data), headers)
            res = conn.getresponse()
            body = res.read()
        finally:
            conn.close()
        self.note(node=node, method=method, route=path.split("/")[1], status=res.status)
        assert res.status == expected_status
        return body if raw else (json.loads(body) if body else None)

    def issue(self, node, expected_status):
        return self.api(node, "POST", "/certificates", expected_status,
                        {"enrollment_id": self.eid}, token=self.write)

    def setup_fixtures(self):
        self.openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "5",
                     "-subj", "/CN=Disposable Lab CA", "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign,digitalSignature",
                     "-addext", "subjectKeyIdentifier=hash")
        self.write = self.api("A", "POST", "/api-keys", 201,
                              dict(name="write", actor="lab-write", scopes=["write"]))["token"]
        self.issuer = self.api("A", "POST", "/issuers", 201, dict(
            name="root", kind="root_ca", certificate_pem=(self.root/"ca.pem").read_text(),
            key_ref=str(self.root/"ca.key"), crl_distribution_points=[self.dp]))["id"]
        self.identity = self.api("A", "POST", "/identities", 201, dict(
            type="machine", name=DNS, allowed_dns_names=[DNS], allowed_ip_addresses=[HOST]),
            token=self.write)["id"]
        self.profile = self.api("A", "POST", "/certificate-profiles", 201, dict(
            name="server", issuer_id=self.issuer, validity_period_seconds=86400,
            allowed_dns_patterns=[DNS], allowed_ip_ranges=[HOST+"/32"],
            key_usage=dict(critical=True, values=["digital_signature"]),
            extended_key_usage=dict(values=["server_auth"]), basic_constraints=dict(critical=True, ca=False),
            subject_key_identifier=True, authority_key_identifier=True))["id"]
        self.eid = self.prepare()

    def prepare(self):
        self.openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                     "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN="+DNS,
                     "-addext", f"subjectAltName=DNS:{DNS},IP:{HOST}")
        pending = self.api("A", "POST", "/enrollments", 201, dict(
            identity_id=self.identity, issuer_id=self.issuer, profile_id=self.profile,
            csr_pem=(self.root/"leaf.csr").read_text(), requested_subject="CN="+DNS,
            requested_dns_names=[DNS], requested_ip_addresses=[HOST], requested_not_after=stamp(10)),
            token=self.write)
        assert pending["status"] == "pending"
        self.api("A", "POST", "/enrollments/"+pending["id"]+"/approve")
        return pending["id"]

    def verify(self, pem, serial):
        (self.root/"check.pem").write_text(pem)
        self.openssl("verify", "-CAfile", "ca.pem", "-verify_hostname", DNS, "-verify_ip",
                     HOST, "-purpose", "sslserver", "check.pem")
        assert self.openssl("req", "-in", "leaf.csr", "-pubkey", "-noout") == self.openssl(
            "x509", "-in", "check.pem", "-pubkey", "-noout")
        assert int(self.openssl("x509", "-in", "check.pem", "-serial", "-noout").split("=")[1], 16) == int(serial)
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()

    def records(self, name):
        file = self.root / name
        return [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []

    def calls(self):
        return [entry[2] for entry in self.records("calls")]

    def signs(self):
        return self.calls().count("cert issue")

    def signed(self):
        return [(row[0], row[1]) for row in self.records("signed")]

    def wait_barrier(self):
        blocked = self.root / "blocked"
        wait_for(lambda: blocked.exists() and blocked.stat().st_size > 0)
        self.child = int(blocked.read_text())
        assert os.getpgid(self.child) == self.processes["A"].pid
        assert re.search(r"^PPid:\s+" + str(self.processes["A"].pid) + "$",
                         Path(f"/proc/{self.child}/status").read_text(), re.M)

    def kill_blocked(self):
        proc = self.processes["A"]
        proc.kill()
        assert proc.wait(timeout=5) == -signal.SIGKILL
        self.expected_stop.add("A")
        (self.root / "stop").touch()
        wait_for(lambda: os.waitpid(self.child, os.WNOHANG) == (self.child, 91 << 8))
        self.note(blocked_pid=self.child, reaped=True)

    def wait_expiry(self):
        def remaining():
            [(expiry, seconds)] = self.sql(
                "SELECT lease_expires_at, extract(epoch FROM lease_expires_at-clock_timestamp()) "
                "FROM certificate_issuance_attempts WHERE status='signing'")
            return expiry, float(seconds)
        expiry, seconds = remaining()
        assert 0 < seconds <= 300
        start = time.monotonic()
        time.sleep(seconds + 0.5)
        current, left = remaining()
        elapsed = time.monotonic() - start
        assert current == expiry and left <= 0 and elapsed >= seconds
        self.note(wait_seconds=round(elapsed, 3))

    def collect_children(self, group):
        # This runner is a Linux subreaper. Signal only a directly adopted child
        # in the original service session, with a pinned process handle.
        def adopted(pid):
            # /proc/<pid>/stat fields 4 and 6. comm may include spaces and ')'.
            fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
            return int(fields[1]) == os.getpid() and int(fields[3]) == group

        count = 0
        for entry in Path("/proc").iterdir():
            if not entry.name.isdecimal():
                continue
            pid = int(entry.name)
            try:
                if not adopted(pid):
                    continue
                fd = os.pidfd_open(pid)
                try:
                    if not adopted(pid):
                        continue
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                    os.waitpid(pid, 0)
                    count += 1
                finally:
                    os.close(fd)
            except (FileNotFoundError, ProcessLookupError):
                continue
        return count

    def close(self):
        failures = []
        try:
            (self.root / "stop").touch()
        except OSError:
            failures.append("stop marker")
        for node, proc in reversed(self.processes.items()):
            try:
                if node not in self.expected_stop:
                    if proc.poll() is None:
                        proc.terminate()
                    try:
                        code = proc.wait(timeout=15)
                    except sp.TimeoutExpired:
                        proc.kill()
                        code = proc.wait(timeout=5)
                    if code:
                        failures.append(node)
                while self.collect_children(proc.pid):
                    failures.append("descendant")
            except (OSError, sp.TimeoutExpired):
                failures.append(node)
        if (self.data / "postmaster.pid").exists():
            self.stop_pg()
        if failures:
            raise RuntimeError("abnormal service termination")


FAULT_TARGETS = {
    "R2": ("INSERT", "certificates"),
    "R3": ("UPDATE", "certificate_issuance_attempts"),
    "R4": ("INSERT", "audit_events"),
}


def audit_chain(lab):
    """Check this fresh fixture's full SHA256-v1 chain, SQL head and service view."""
    rows = lab.sql("""
        SELECT hash_algorithm, sequence, id, actor, action, resource_type, resource_id,
               metadata_json, created_at, previous_event_hash, event_hash
        FROM audit_events ORDER BY sequence
    """)
    prev = ""
    for n, row in enumerate(rows, 1):
        alg, seq, uid, actor, action, kind, rid, meta, created, prior, digest = row
        assert (alg, seq, prior) == ("sha256-v1", n, prev)
        utc = created.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")
        # Go marshals struct fields in declaration order but sorts metadata map keys.
        payload = dict(hash_algorithm=alg, sequence=seq, id=uid, actor=actor,
                       action=action, resource_type=kind, resource_id=rid,
                       metadata=json.loads(json.dumps(json.loads(meta), sort_keys=True)),
                       created_at=utc.rstrip("0").rstrip(".") + "Z")
        wire = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        for char in "&<>\u2028\u2029":
            wire = wire.replace(char, "\\u%04x" % ord(char))
        assert hashlib.sha256((prev + wire).encode()).hexdigest() == digest
        prev = digest
    assert lab.sql("""
        SELECT hash_algorithm, latest_sequence, latest_event_hash, checkpoint_sequence,
               checkpoint_event_hash FROM audit_chain_state
    """) == [("sha256-v1", len(rows), prev, 0, "")]
    report = lab.api("A", "GET", "/audit-events/integrity")
    assert report["valid"] is True
    assert (report["last_event_hash"], report["event_count"]) == (prev, len(rows))
    return rows


def issuance_audit(lab):
    return lab.sql("""
        SELECT resource_type, resource_id, metadata_json FROM audit_events
        WHERE action = 'certificate.issued'
    """)


def check_issuance(lab, signatures, *, audited=True):
    """Return certificate ID, serial, PEM, signed timestamp and signing evidence."""
    (cert,) = lab.sql("""
        SELECT id, serial_number, certificate_pem, enrollment_id, status FROM certificates
    """)
    cid, serial, pem, eid, status = cert
    assert cid and (eid, status) == (lab.eid, "valid")
    assert lab.sql("SELECT id, status FROM enrollments") == [(eid, "issued")]
    (attempt,) = lab.sql("""
        SELECT certificate_id, serial_number, certificate_pem, signed_at, signing_evidence_json,
               enrollment_id, status, finalized_at FROM certificate_issuance_attempts
    """)
    assert attempt[:3] == cert[:3] and attempt[3] and attempt[4]
    assert attempt[5:7] == (eid, "finalized") and attempt[7]
    assert lab.signs() == signatures == len(lab.signed())
    assert lab.signed()[-1] == (lab.verify(pem, serial), serial)
    if audited:
        ((kind, rid, metadata),) = issuance_audit(lab)
        assert (kind, rid) == ("certificate", cid)
        meta = json.loads(metadata)
        assert (meta["certificate_id"], meta["enrollment_id"], str(meta["serial_number"])) == (
            cid, eid, serial)
    else:
        assert not issuance_audit(lab)
    return attempt[:5]


def repair_audit(lab, original, history):
    assert not lab.sql("SELECT id FROM outbox_messages WHERE type='certificate.issued'")
    for expected in (1, 0):
        result = lab.api("A", "POST", "/audit-events/repair/issuance")
        assert result == {"repaired_count": expected} and type(result["repaired_count"]) is int
        assert check_issuance(lab, 1) == original
        assert not lab.sql("SELECT id FROM outbox_messages WHERE type='certificate.issued'")
        current = audit_chain(lab)
        assert current[:len(history)] == history and len(current) == len(history) + expected
        history = current
    lab.note(repaired=[1, 0], chain_length=len(history), signatures=1, certificates=1)


def pending_issuance(lab, case):
    assert not lab.sql("SELECT id FROM certificates") and not issuance_audit(lab)
    assert lab.sql("SELECT id, status FROM enrollments") == [(lab.eid, "approved")]
    (row,) = lab.sql("""
        SELECT certificate_id, serial_number, certificate_pem, signed_at, signing_evidence_json,
               enrollment_id, status, finalized_at, lease_expires_at, signing_started_at
        FROM certificate_issuance_attempts
    """)
    assert row[5] == lab.eid and row[7] is None
    assert lab.signs() == len(lab.signed()) == 1
    if case == "R2":
        assert row[6] == "signed" and row[8] is None and all(row[:5])
        assert lab.signed()[0] == (lab.verify(row[2], row[1]), row[1])
    else:
        assert row[:5] == ("", "", "", None, "") and row[6] == "signing"
        assert (row[8] - row[9]).total_seconds() == 300
    return row


def persistence(lab, case):
    """R2/R3/R4. lab.sql checks the cluster identity on each connection."""
    event, table = FAULT_TARGETS[case]
    marker = f"PKI_{case}_TARGET_REACHED"
    required = {
        "audit_events": {"resource_id", "action"},
        "certificates": {"id", "enrollment_id", "serial_number", "certificate_pem"},
        "certificate_issuance_attempts": {
            "enrollment_id", "status", "certificate_id", "serial_number",
            "certificate_pem", "signing_evidence_json", "lease_expires_at",
            "signing_started_at", "signed_at", "finalized_at",
        },
    }
    for name, columns in required.items():
        observed = lab.sql("SELECT column_name FROM information_schema.columns "
                           "WHERE table_schema='public' AND table_name=%s", (name,))
        assert columns <= {col for col, in observed}
    assert lab.sql("SELECT id, status FROM enrollments") == [(lab.eid, "approved")]
    assert not lab.sql("SELECT id FROM certificates") and not issuance_audit(lab)
    assert not lab.sql("SELECT enrollment_id FROM certificate_issuance_attempts")
    assert lab.signs() == 0 and lab.log_count(marker) == 0
    if case == "R4":
        baseline = audit_chain(lab)
    objects = """
        SELECT to_regclass('public.pki_test_fault_control'),
               to_regprocedure('public.pki_test_fault()'),
               (SELECT count(*) FROM pg_trigger WHERE tgname = 'pki_test_failure')
    """
    assert lab.sql(objects) == [(None, None, 0)]
    lab.sql(Path(__file__).with_name("faults.sql").read_text(encoding="utf-8"))
    try:
        control = (lab.root.name, case, lab.eid)
        lab.sql("INSERT INTO public.pki_test_fault_control VALUES (%s, %s, %s)", control)
        assert lab.sql("SELECT * FROM public.pki_test_fault_control") == [control]
        # Both SQL identifiers are restricted to the constants in FAULT_TARGETS.
        lab.sql(f"CREATE TRIGGER pki_test_failure BEFORE {event} ON public.{table} "
                "FOR EACH ROW EXECUTE FUNCTION public.pki_test_fault()")
        failure = lab.issue("A", 500)
        assert set(failure) == {"error"} and failure["error"] in (
            "internal server error", "storage failure")
        assert lab.log_count(marker) == 1
        if case == "R4":
            original = check_issuance(lab, 1, audited=False)
            history = audit_chain(lab)
            assert history[:len(baseline)] == baseline
        else:
            pending = pending_issuance(lab, case)
        lab.note(fault_marker=marker, http_failure=500, initial_signatures=1)
    finally:
        lab.sql(f"DROP TRIGGER IF EXISTS pki_test_failure ON public.{table}; "
                "DROP FUNCTION public.pki_test_fault(); DROP TABLE public.pki_test_fault_control;")
        assert lab.sql(objects) == [(None, None, 0)]

    if case == "R4":
        repair_audit(lab, original, history)
        return
    lab.start("B")
    if case == "R3":
        assert lab.sql("SELECT lease_expires_at > clock_timestamp() "
                       "FROM certificate_issuance_attempts") == [(True,)]
        lab.issue("B", 409)
        assert pending_issuance(lab, case) == pending
        lab.wait_expiry()
        assert pending_issuance(lab, case) == pending
        lab.note(active_retry=409)
    result = lab.issue("B", 201)
    signatures = 2 if case == "R3" else 1
    final = check_issuance(lab, signatures)
    assert (result["id"], str(result["serial_number"]), result["certificate_pem"]) == final[:3]
    if case == "R2":
        assert final == pending[:5]
    lab.note(final_status=201, signatures=signatures, certificates=1, issuance_audits=1)


def lease(lab):
    """R1. Compete with a live signer, then recover its abandoned lease."""
    import http.client
    import time
    from concurrent.futures import ThreadPoolExecutor

    def untouched():
        [(eid, status, lifetime, expiry, pem, signed)] = lab.sql(
            "SELECT enrollment_id, status, "
            "extract(epoch FROM lease_expires_at - signing_started_at), "
            "lease_expires_at, certificate_pem, signed_at "
            "FROM certificate_issuance_attempts"
        )
        assert (eid, status, lifetime, pem, signed) == (lab.eid, "signing", 300, "", None)
        assert lab.sql("SELECT id, status FROM enrollments") == [(eid, "approved")]
        assert not lab.sql("SELECT id FROM certificates")
        assert not lab.sql("SELECT id FROM audit_events WHERE action='certificate.issued'")
        assert not lab.sql("SELECT id FROM outbox_messages WHERE type='certificate.issued'")
        assert lab.signs() == 0
        return expiry

    def conflict(expiry):
        lab.issue("B", 409)
        assert untouched() == expiry
        assert lab.sql("SELECT clock_timestamp() < %s", (expiry,)) == [(True,)]

    lab.start("B")
    a, b = lab.processes["A"], lab.processes["B"]
    assert a.pid != b.pid and a.poll() is None and b.poll() is None
    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(lab.issue, "A", 201)
        lab.wait_barrier()
        try:
            assert not pending.done() and a.poll() is None
            expiry = untouched()
            conflict(expiry)
            assert not pending.done() and a.poll() is None
        finally:
            lab.kill_blocked()
        assert a.poll() is not None
        try:
            pending.result(timeout=5)
        except (http.client.RemoteDisconnected, ConnectionResetError):
            pass
        else:
            raise AssertionError("A returned a certificate while blocked")

    conflict(expiry)
    lab.note(active_conflicts=2, signs_before_expiry=0)
    lab.wait_expiry()
    assert untouched() == expiry
    assert lab.sql("SELECT clock_timestamp() >= %s", (expiry,)) == [(True,)]
    elapsed = time.monotonic() - started
    assert elapsed >= 300
    cert = lab.issue("B", 201)
    assert b.poll() is None and lab.signs() == 1
    cid, serial, pem = cert["id"], cert["serial_number"], cert["certificate_pem"]
    digest = lab.verify(pem, serial)
    assert lab.signed() == [(digest, str(serial))]
    assert [node for node, _, op in lab.records("calls") if op == "cert issue"] == ["B"]
    assert lab.sql(
        "SELECT enrollment_id, status, certificate_id, serial_number, certificate_pem "
        "FROM certificate_issuance_attempts"
    ) == [(lab.eid, "finalized", cid, serial, pem)]
    assert lab.sql("SELECT id, status FROM enrollments") == [(lab.eid, "issued")]
    assert lab.sql(
        "SELECT enrollment_id, id, serial_number, certificate_pem, status FROM certificates"
    ) == [(lab.eid, cid, serial, pem, "valid")]
    assert lab.sql(
        "SELECT resource_id FROM audit_events WHERE action='certificate.issued'"
    ) == [(cid,)]
    lab.note(elapsed_seconds=round(elapsed, 3), final_signs=1, issued=1, der_sha256=digest)


def outage(lab):
    """R5. A database outage must not create a signature or a phantom commit."""
    import datetime as dt
    import email.utils
    import hashlib
    import re
    import socket

    def cluster():
        [row] = lab.sql(
            "SELECT system_identifier, current_setting('data_directory'), "
            "pg_postmaster_start_time() FROM pg_control_system()"
        )
        return row

    def snapshot():
        # Hash complete rows in a canonical order. Do not persist row values.
        from psycopg2 import sql
        tables = lab.sql("SELECT tablename FROM pg_tables WHERE schemaname='public'")
        result = {}
        for (table,) in tables:
            [(digest,)] = lab.sql(sql.SQL(
                "SELECT encode(sha256(convert_to(coalesce(jsonb_agg(to_jsonb(r) "
                "ORDER BY to_jsonb(r)::text)::text, '[]'), 'UTF8')), 'hex') "
                "FROM public.{} r"
            ).format(sql.Identifier(table)))
            result[table] = digest
        assert {"certificates", "audit_events", "crl_publications", "revocations"} <= result.keys()
        return result

    def unpublished():
        with socket.socket() as client:
            client.settimeout(1)
            assert client.connect_ex(("127.0.0.1", lab.pgport)) != 0
        assert service.poll() is None

    def publish_body(hours):
        next_update = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=hours)
        return {"issuer_id": lab.issuer, "distribution_point": lab.dp,
                "next_update": next_update.strftime("%Y-%m-%dT%H:%M:%SZ")}

    def request(serial):
        lab.openssl("ocsp", "-issuer", "ca.pem", "-sha256", "-serial", hex(int(serial)),
                    "-nonce", "-reqout", "query.der")
        return (lab.root / "query.der").read_bytes()

    def ocsp(serial, expected, revoked_at=None):
        answer = lab.api("A", "POST", "/ocsp", 200, request(serial), public=True, raw=True)
        (lab.root / "answer.der").write_bytes(answer)
        output = lab.openssl("ocsp", "-reqin", "query.der", "-respin", "answer.der",
                             "-CAfile", "ca.pem", "-resp_text")
        assert "Response verify OK" in output and "OCSP Nonce:" in output
        assert "Nonce Verify error" not in output and "no nonce" not in output.lower()
        # Exclude any embedded responder certificate printed after the response.
        output = output.partition("Signature Algorithm:")[0]
        assert output.count("Cert Status:") == output.count("Serial Number:") == 1
        assert "Cert Status: " + expected in output
        assert int(re.search(r"Serial Number: ([0-9a-fA-F]+)", output)[1], 16) == int(serial)
        if revoked_at is not None:
            assert "keyCompromise" in output
            stamp = re.search(r"Revocation Time: (.*)", output)[1]
            assert email.utils.parsedate_to_datetime(stamp) == revoked_at

    def crl(publication, number):
        body = lab.api("A", "GET", crl_path, public=True, raw=True)
        assert body == publication["crl_pem"].encode()
        (lab.root / "published.crl").write_bytes(body)
        output = lab.openssl("crl", "-in", "published.crl", "-verify", "-CAfile",
                             "ca.pem", "-noout", "-text")
        assert "verify OK" in output and "Key Compromise" in output
        assert int(re.search(r"X509v3 CRL Number:\s+(\d+)", output)[1]) == number
        assert int(re.search(r"Serial Number: ([0-9a-fA-F]+)", output)[1], 16) == int(serial)
        stamp = re.search(r"Revocation Date: (.*)", output)[1]
        assert email.utils.parsedate_to_datetime(stamp) == revoked_at
        check = lab.openssl("verify", "-CAfile", "ca.pem", "-crl_check", "-CRLfile",
                            "published.crl", "original.pem", rc=2)
        assert "error 23 at 0 depth" in check

    service = lab.processes["A"]
    cert = lab.issue("A", 201)
    serial, pem = cert["serial_number"], cert["certificate_pem"]
    lab.verify(pem, serial)
    (lab.root / "original.pem").write_text(pem)
    ocsp(serial, "good")
    route = "/certificates/" + cert["id"] + "/revoke"
    result = lab.api("A", "POST", route, 200, {"reason": "key_compromise"})
    assert result["status"] == "revoked"
    [(cid, reason, timestamp)] = lab.sql(
        "SELECT certificate_id, reason, revoked_at FROM revocations"
    )
    assert cid == cert["id"] and reason == "key_compromise"
    revoked_at = timestamp.replace(microsecond=0)
    crl_path = "/issuers/" + lab.issuer + "/crl"
    first = lab.api("A", "POST", "/crls", 201, publish_body(4))
    crl(first, 1)
    ocsp(serial, "revoked", revoked_at)
    pending = lab.prepare()
    body = {"enrollment_id": pending}
    fresh = publish_body(6)
    query = request(serial)
    before = snapshot()
    old = cluster()
    calls = lab.calls()
    assert {"cert issue", "crl generate", "ocsp respond"} <= set(calls)

    lab.stop_pg()
    unpublished()
    assert lab.api("A", "GET", "/readyz", 503, public=True) == {
        "status": "not_ready", "error": "readiness check failed"
    }
    for method, path, data, public in (
        ("POST", "/certificates", body, False),
        ("POST", "/crls", fresh, False),
        ("GET", crl_path, None, True),
        ("POST", "/ocsp", query, True),
    ):
        assert lab.api("A", method, path, 500, data, public=public) == {
            "error": "internal server error"
        }
    unpublished()
    assert lab.calls() == calls + ["ocsp inspect"]
    lab.note(ready_down=503, failed_operations=4, signatures_while_down=0)

    lab.start_pg()
    new = cluster()
    assert old[:2] == new[:2] and old[2] != new[2]
    assert snapshot() == before
    assert lab.api("A", "GET", "/readyz", public=True) == {"status": "ok"}
    assert lab.sql("SELECT certificate_pem, status FROM certificates") == [(pem, "revoked")]
    crl(first, 1)
    ocsp(serial, "revoked", revoked_at)
    second = lab.api("A", "POST", "/crls", 201, fresh)
    assert lab.sql("SELECT crl_number, crl_pem FROM crl_publications ORDER BY crl_number") == [
        (1, first["crl_pem"]), (2, second["crl_pem"])
    ]
    crl(second, 2)
    ocsp(serial, "revoked", revoked_at)
    retry = lab.api("A", "POST", "/certificates", 201, body)
    second_digest = lab.verify(retry["certificate_pem"], retry["serial_number"])
    assert lab.signed()[-1] == (second_digest, str(retry["serial_number"]))
    assert lab.sql(
        "SELECT c.id, c.serial_number, c.certificate_pem, c.status, a.status, e.status "
        "FROM certificates c JOIN certificate_issuance_attempts a ON a.certificate_id=c.id "
        "AND a.enrollment_id=c.enrollment_id JOIN enrollments e ON e.id=c.enrollment_id "
        "WHERE c.enrollment_id=%s", (pending,)
    ) == [(retry["id"], str(retry["serial_number"]), retry["certificate_pem"],
           "valid", "finalized", "issued")]
    ocsp(retry["serial_number"], "good")
    assert lab.sql("SELECT count(*) FROM certificates") == [(2,)]
    operations = lab.calls()[len(calls):]
    signing = [op for op in operations if op in {"crl generate", "cert issue", "ocsp respond"}]
    assert signing == ["ocsp respond", "crl generate", "ocsp respond", "cert issue", "ocsp respond"]
    lab.note(tables_preserved=len(before), crl_number=2, certificates=2,
             original_crl_sha256=hashlib.sha256(first["crl_pem"].encode()).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--commit", required=True, help="40 hex service build stamp")
    parser.add_argument("--approval", required=True, help="non-secret owner approval reference")
    for name in ("core", "service"):
        parser.add_argument("--" + name, type=Path, required=True)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--work-dir", type=Path, required=True, help="existing private scratch directory")
    parser.add_argument("--evidence-dir", type=Path, required=True, help="existing private output directory")
    args = parser.parse_args()
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        parser.error("requires Linux pidfd support")
    if not __debug__ or sys.platform != "linux" or os.geteuid() == 0:
        parser.error("requires unprivileged Linux with assertions enabled")
    if not re.fullmatch("[0-9a-f]{40}", args.commit) or not re.fullmatch("[A-Za-z0-9._-]{1,64}", args.approval):
        parser.error("invalid commit or approval reference")
    for folder in (args.work_dir, args.evidence_dir):
        if not folder.is_dir() or folder.is_symlink() or folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
            parser.error("private directory required")
    args.core, args.service = args.core.resolve(), args.service.resolve()
    def pinned():
        return digest(args.core) == args.core_sha256 and digest(args.service) == args.service_sha256
    if not pinned():
        parser.error("binary digest mismatch")
    if any(key.startswith(("PG", "ANOPKI_")) for key in os.environ):
        parser.error("clear PostgreSQL and service overrides")
    os.umask(0o077)
    if ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) != 0:
        parser.error("child subreaper unavailable")
    sources = {name: digest(Path(__file__).with_name(name)) for name in
               ("run.py", "faults.sql", "core_observer.py")}
    evidence = dict(sources=sources, case=args.case, service_stamp=args.commit, approval=args.approval,
                    service_sha256=args.service_sha256, core_sha256=args.core_sha256,
                    result="FAIL", cleanup=False, events=[])
    def interrupt(*_):
        raise InterruptedError()
    signal.signal(signal.SIGTERM, interrupt)
    with (args.evidence_dir / (args.case+".json")).open("x") as output:
        root = Path(tempfile.mkdtemp(prefix=args.case+"-", dir=args.work_dir)).resolve()
        lab = Lab(args, root, evidence)
        try:
            try:
                lab.init()
                if args.case == "R1":
                    lease(lab)
                elif args.case == "R5":
                    outage(lab)
                else:
                    persistence(lab, args.case)
                assert pinned() and all(digest(Path(__file__).with_name(n)) == h for n, h in sources.items())
                lab.note(operations=lab.records("calls"), signatures=lab.records("signed"))
            finally:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
                try:
                    lab.close()
                finally:
                    if not (lab.data / "postmaster.pid").exists():
                        shutil.rmtree(root)
                evidence["cleanup"] = not root.exists()
            assert evidence["cleanup"]
            evidence["result"] = "PASS"
        except (Exception, KeyboardInterrupt) as exc:
            evidence["error"] = type(exc).__name__
            evidence["location"] = [(f.name, f.lineno) for f in traceback.extract_tb(exc.__traceback__)]
        json.dump(evidence, output, indent=2)
    print(args.case, evidence["result"], evidence.get("location", []))
    return int(evidence["result"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
