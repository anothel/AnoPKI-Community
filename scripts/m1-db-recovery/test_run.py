# SPDX-License-Identifier: MPL-2.0
"""Offline tests of the recovery harness. No live acceptance credit."""
import datetime as dt
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import run


class RecoveryChecks(unittest.TestCase):
    def setUp(self):
        # A real socket, database connection or child process is never needed.
        for target in ("socket.socket", "psycopg2.connect", "subprocess.Popen"):
            guard = patch(target, side_effect=RuntimeError("unexpected live dependency"))
            guard.start()
            self.addCleanup(guard.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.lab = Mock(spec=run.Lab)
        self.lab.root = Path(temp.name)
        self.lab.eid = "enrollment"
        self.lab.signs.return_value = 1
        self.lab.signed.return_value = [("digest", "17")]
        self.lab.verify.return_value = "digest"
        self.lab.processes = {
            name: Mock(pid=pid, poll=Mock(return_value=None))
            for name, pid in (("A", 10), ("B", 11))
        }

    def args(self):
        root = self.lab.root
        program = root / "fixture"
        program.write_bytes(b"static placeholder")
        pin = run.digest(program)
        return ["run.py", "--case", "R3", "--commit", "1" * 40, "--approval", "PKI-18",
                "--core", str(program), "--core-sha256", pin,
                "--service", str(program), "--service-sha256", pin,
                "--work-dir", str(root), "--evidence-dir", str(root)]

    def test_cli_preflight_rejections(self):
        for flag, value in (("--case", "R6"), ("--approval", ""), ("--commit", "HEAD"),
                            ("--core-sha256", "0" * 64), ("--service-sha256", "0" * 64)):
            with self.subTest(flag=flag):
                argv = self.args()
                argv[argv.index(flag) + 1] = value
                self.reject(argv)
        self.reject(self.args(), PGHOST="unwanted")
        self.reject(self.args(), ANOPKI_DB_DSN="unwanted")
        self.lab.root.chmod(0o755)
        self.reject(self.args())

    def reject(self, argv, **env):
        with patch.dict(os.environ, env, clear=True), patch("sys.argv", argv), \
                patch("os.geteuid", return_value=1000), patch("run.Lab") as make_lab, \
                patch("run.ctypes.CDLL") as native, redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:
            run.main()
        self.assertEqual(raised.exception.code, 2)
        native.assert_not_called()
        make_lab.assert_not_called()

    def test_setup_failure_is_redacted_and_cleanup_required(self):
        argv = self.args()
        lab = self.lab
        lab.data = lab.root / "nonexistent"
        lab.init.side_effect = RuntimeError("synthetic-sensitive")
        with patch.dict(os.environ, {}, clear=True), patch("sys.argv", argv), \
                patch("os.geteuid", return_value=1000), patch("run.Lab", return_value=lab), \
                patch("run.ctypes.CDLL") as native, patch("signal.signal"), \
                patch("os.umask"), redirect_stdout(io.StringIO()) as output:
            native.return_value.prctl.return_value = 0
            self.assertEqual(run.main(), 1)
        lab.close.assert_called_once()
        evidence = (lab.root / "R3.json").read_text()
        self.assertNotIn("synthetic-sensitive", output.getvalue() + evidence)
        report = json.loads(evidence)
        self.assertEqual(report["result"], "FAIL")
        self.assertIs(report["cleanup"], True)

    def test_reject_other_cluster_before_write(self):
        with patch("run.free_port", return_value=9000):
            lab = run.Lab(Mock(), self.lab.root, {"events": []})
        with patch("psycopg2.connect") as connect:
            cursor = connect.return_value.cursor.return_value.__enter__.return_value
            cursor.fetchone.return_value = ("recovery", "different", run.HOST, 9000, 16)
            with self.assertRaises(AssertionError):
                lab.sql("CREATE TABLE should_not_run (i int)")
            self.assertEqual(cursor.execute.call_count, 1)
            connect.return_value.close.assert_called_once()

    def test_http_unexpected_success_is_redacted(self):
        with patch("run.free_port", return_value=9000):
            lab = run.Lab(Mock(), self.lab.root, {"events": []})
        lab.processes, lab.ports = self.lab.processes, {"A": 9001}
        with patch("http.client.HTTPConnection") as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 201
            response.read.return_value = b"synthetic-body"
            with self.assertRaises(AssertionError):
                lab.api("A", "POST", "/certificates/synthetic-id", 500, {"field": "synthetic"})
            conn.return_value.close.assert_called_once()
        self.assertNotIn("synthetic", json.dumps(lab.evidence))

    def test_r1_reject_signature_before_barrier_release(self):
        lab = self.lab
        lab.sql.side_effect = [
            [(lab.eid, "signing", 300, "expiry", "", None)],
            [(lab.eid, "approved")], [], [], [],
        ]
        with patch("concurrent.futures.ThreadPoolExecutor") as pool:
            job = pool.return_value.__enter__.return_value.submit.return_value
            job.done.return_value = False
            with self.assertRaises(AssertionError):
                run.lease(lab)
        lab.signs.assert_called_once()
        lab.kill_blocked.assert_called_once()
        lab.wait_expiry.assert_not_called()

    def test_faults_reject_missing_schema_before_ddl(self):
        for case in ("R2", "R3", "R4"):
            with self.subTest(case=case):
                lab = self.lab
                lab.sql.reset_mock()
                lab.sql.return_value = []
                with self.assertRaises(AssertionError):
                    run.persistence(lab, case)
                self.assertEqual(lab.sql.call_count, 1)
                self.assertIn("information_schema.columns", lab.sql.call_args.args[0])

    def pending(self, case, row):
        self.lab.sql.side_effect = [[], [], [(self.lab.eid, "approved")], [row]]
        return run.pending_issuance(self.lab, case)

    def test_r2_reject_wrong_digest_serial_or_extra_signature(self):
        row = ("c", "17", "pem", "signed_at", "evidence", self.lab.eid, "signed", None, None, 1)
        self.assertEqual(self.pending("R2", row), row)
        for observed in ([("wrong", "17")], [("digest", "18")], [("digest", "17")] * 2):
            self.lab.signed.return_value = observed
            self.lab.signs.return_value = len(observed)
            with self.assertRaises(AssertionError):
                self.pending("R2", row)

    def test_r3_reject_partial_persistence_or_wrong_lease(self):
        start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        row = ("", "", "", None, "", self.lab.eid, "signing", None,
               start + dt.timedelta(seconds=300), start)
        self.assertEqual(self.pending("R3", row), row)
        for field in (0, 1, 2, 3, 4, 5, 6, 7, 8):
            with self.subTest(field=field):
                mixed = list(row)
                mixed[field] = start if field == 8 else "unexpected"
                with self.assertRaises(AssertionError):
                    self.pending("R3", tuple(mixed))

    def test_r4_reject_tampering_even_when_api_reports_valid(self):
        digest = "6857795f21fe70a2560668cf235e09ab524460be87368f527c9e3086b09c6ebc"
        stamp = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        event = ("sha256-v1", 1, "i", "a", "issued", "certificate", "c",
                 '{"z":2,"a":1}', stamp, "", digest)
        self.lab.api.return_value = dict(valid=True, last_event_hash=digest, event_count=1)
        head = [("sha256-v1", 1, digest, 0, "")]
        self.lab.sql.side_effect = [[event], head]
        self.assertEqual(run.audit_chain(self.lab), [event])
        self.lab.sql.side_effect = [[event[:3] + ("altered",) + event[4:]], head]
        with self.assertRaises(AssertionError):
            run.audit_chain(self.lab)

    def test_r4_reject_repeated_repair_or_boolean_count(self):
        with patch.object(run, "check_issuance", return_value="same"), \
                patch.object(run, "audit_chain", return_value=["existing", "added"]):
            self.lab.sql.return_value = []
            for counts in ((True,), (1, 1), (1, False)):
                self.lab.api.side_effect = [{"repaired_count": n} for n in counts]
                with self.assertRaises(AssertionError):
                    run.repair_audit(self.lab, "same", ["existing"])
            self.lab.api.side_effect = [{"repaired_count": 1}, {"repaired_count": 0}]
            run.repair_audit(self.lab, "same", ["existing"])

    def test_r5_reject_invalid_ocsp_before_shutdown(self):
        lab = self.lab
        lab.issue.return_value = dict(serial_number="17", certificate_pem="fixture", id="c")
        (lab.root / "query.der").write_bytes(b"request")
        lab.api.return_value = b"response"
        output = "Response verify OK\nOCSP Nonce:\nCert Status: good\nSerial Number: 11"
        for invalid in (output.replace("OK", "FAIL"), output + "\nNonce Verify error",
                        output.replace("good", "revoked"), output.replace("11", "12")):
            lab.openssl.side_effect = ["", invalid]
            with self.assertRaises(AssertionError):
                run.outage(lab)
            lab.stop_pg.assert_not_called()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    unittest.main()
