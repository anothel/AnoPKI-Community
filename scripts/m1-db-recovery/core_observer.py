# SPDX-License-Identifier: MPL-2.0
"""Private copy invoked only by a disposable recovery runner."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import time


def append(path, entry):
    with path.open("a", encoding="ascii") as stream:
        stream.write(json.dumps(entry) + "\n")


def main():
    root = Path(__file__).resolve().parent
    node = Path(__file__).name
    config = json.loads((root / "observer.json").read_text())
    core = config["core"]
    argv = sys.argv[1:]
    op = " ".join(argv[:2])
    if op == "cert issue" and config["case"] == "R1" and node == "A":
        # A is deliberately held before exec. A parent failure must never
        # release this request into the signer.
        (root / "blocked").write_text(str(os.getpid()))
        end = time.monotonic() + 25
        while time.monotonic() < end and not (root / "stop").exists():
            time.sleep(0.01)
        return 91
    known = {"cert issue", "crl generate", "ocsp respond", "ocsp inspect",
             "ocsp inspect-issuer", "ocsp validate-responder", "csr inspect", "backend info"}
    append(root / "calls", [node, os.getpid(), op if op in known else "other"])
    if op != "cert issue":
        os.execv(core, [core, *argv])
    child = subprocess.Popen([core, *argv])
    code = child.wait()
    if code < 0:
        os.kill(os.getpid(), -code)
        return 1
    if code == 0:
        result = json.loads(Path(argv[argv.index("--out") + 1]).read_bytes())
        pem = result["certificate_pem"]
        serial = str(result["serial_number"])
        leaf = root / ("verify-" + str(os.getpid()))
        try:
            leaf.write_text(pem)
            def check(*args):
                return subprocess.check_output(["openssl", *args], cwd=root,
                                               stderr=subprocess.DEVNULL, timeout=10)
            check("verify", "-CAfile", "ca.pem", "-verify_hostname", config["dns"],
                  "-verify_ip", "127.0.0.1", str(leaf))
            if check("req", "-in", "leaf.csr", "-pubkey", "-noout") != check(
                    "x509", "-in", str(leaf), "-pubkey", "-noout"):
                raise ValueError("CSR mismatch")
            if int(check("x509", "-in", str(leaf), "-noout", "-serial").split(b"=")[1], 16) != int(serial):
                raise ValueError("serial mismatch")
            digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            append(root / "signed", [digest, serial, child.pid])
        finally:
            leaf.unlink(missing_ok=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
