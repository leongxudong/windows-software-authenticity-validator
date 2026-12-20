"""Validate a real publisher-signed PE and an inert, tampered copy; never execute either."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

URL = "https://live.sysinternals.com/sigcheck64.exe"


def invoke(args, output, expected):
    proc = subprocess.run([sys.executable, "-m", "windows_software_authenticity_validator",
                           *map(str, args), "--json"], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=180)
    output.write_text(proc.stdout, encoding="utf-8")
    report = json.loads(proc.stdout)
    if proc.returncode != expected:
        raise RuntimeError(f"Expected exit {expected}, got {proc.returncode}: {proc.stdout}")
    return report


def change_signed_section(original, tampered):
    # Change exactly one byte within a file-backed executable PE section.
    # Not an executable test: the modified file is inspected only.
    data = bytearray(original.read_bytes())
    if data[:2] != b"MZ":
        raise ValueError("Fixture is not a PE")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe+4] != b"PE\0\0":
        raise ValueError("Invalid PE signature")
    count = struct.unpack_from("<H", data, pe+6)[0]
    opt_size = struct.unpack_from("<H", data, pe+20)[0]
    for index in range(count):
        offset = pe + 24 + opt_size + index*40
        name = bytes(data[offset:offset+8]).rstrip(b"\0")
        size, raw = struct.unpack_from("<II", data, offset+16)
        if name == b".text" and size and 0 < raw < len(data):
            data[raw] ^= 1
            tampered.write_bytes(data)
            return
    raise ValueError("No raw .text section found")


def check(report, name):
    matches = [c for c in report["checks"] if c["name"] == name]
    if len(matches) != 1:
        raise AssertionError(f"Missing check {name}: {report}")
    return matches[0]


def main():
    output = Path("lab-evidence")
    output.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wsav-lab-") as folder:
        root = Path(folder)
        signed = root / "signed.exe"
        clean = invoke([URL, "--output", signed, "--offline"], output / "signed.json", 1)
        for name in ("sha256", "embedded_authenticode_digest", "authenticode_signature", "certificate_chain", "signer_certificate_validity", "rfc3161_timestamp"):
            assert check(clean, name)["status"] == "PASS", clean
        assert "Microsoft" in check(clean,"signer_certificate_validity")["details"]["signer_certificate"]["subject"], clean
        assert check(clean,"revocation_checking")["status"] == "WARNING", clean
        tampered = root / "tampered.exe"
        change_signed_section(signed, tampered)
        altered = invoke(["--file", tampered, "--offline", "--expected-sha256", clean["sha256"]],
                         output / "tampered.json", 2)
        assert check(altered, "embedded_authenticode_digest")["status"] == "FAIL", altered
        assert check(altered, "sha256")["status"] == "FAIL", altered
        assert check(altered, "authenticode_signature")["status"] == "FAIL", altered
        unsigned = root / "unsigned.exe"
        unsigned.write_bytes(b"WSAV intentionally inert unsigned test fixture")
        reject = invoke(["--file", unsigned, "--offline"], output / "unsigned.json", 2)
        assert check(reject, "embedded_authenticode_digest")["status"] == "FAIL", reject
        # Online trust is a separate environmental observation. Network/CRL failures
        # are not a signature-validation regression and must never be reported PASS.
        proc = subprocess.run([sys.executable, "-m", "windows_software_authenticity_validator",
                               "--file", str(signed), "--expected-sha256", clean["sha256"], "--json"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
        (output / "signed-online.json").write_text(proc.stdout, encoding="utf-8")
        online = json.loads(proc.stdout)
        for name in ("sha256", "embedded_authenticode_digest", "authenticode_signature", "rfc3161_timestamp"):
            assert check(online, name)["status"] == "PASS", online
        rc = check(online, "revocation_checking")
        assert rc["status"] in ("PASS", "FAIL"), online
        assert proc.returncode == {"PASS":0, "WARNING":1, "FAIL":2}[online["overall_status"]], online
        if rc["status"] == "FAIL":
            assert online["overall_status"] == "FAIL", online
        print("Observed online revocation verdict:", rc["status"], online["overall_status"])
        evidence = {"commit": os.getenv("GITHUB_SHA", "local"), "source": URL,
                    "signed_sha256": hashlib.sha256(signed.read_bytes()).hexdigest(),
                    "tampered_sha256": hashlib.sha256(tampered.read_bytes()).hexdigest(),
                    "outcomes": {"signed_offline": clean["overall_status"], "tampered": altered["overall_status"],
                                 "unsigned": reject["overall_status"], "signed_online": online["overall_status"],
                                 "online_revocation": rc["status"]}, "executed_samples": False}
        (output / "evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
        print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
