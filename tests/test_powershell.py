from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from windows_software_authenticity_validator.errors import InspectionError
from windows_software_authenticity_validator.powershell import inspect_with_powershell


def payload() -> dict[str, object]:
    return {
        "sha256": "a" * 64,
        "signature_status": "Valid",
        "signature_type": "Authenticode",
        "signature_status_message": "Signature verified.",
        "signer_certificate": {"subject": "CN=Publisher"},
        "timestamp_certificate": {"subject": "CN=TSA"},
        "certificate_chain_valid": True,
        "certificate_chain_status": [],
        "certificate_chain": [],
        "certificate_valid_at_verification_time": True,
        "verification_time": "2026-01-01T00:00:00Z",
        "revocation_mode": "Online",
    }


def test_parses_powershell_json(tmp_path: Path) -> None:
    executable = tmp_path / "powershell.exe"
    executable.write_text("")
    target = tmp_path / "setup.exe"
    target.write_bytes(b"inert")

    def runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert "-FilePath" in command
        return subprocess.CompletedProcess(command, 0, json.dumps(payload()), "")

    result = inspect_with_powershell(
        target,
        powershell_path=str(executable),
        runner=runner,
    )
    assert result.signature_status == "Valid"
    assert result.sha256 == "A" * 64


def test_passes_offline_and_timestamp_switches(tmp_path: Path) -> None:
    executable = tmp_path / "powershell.exe"
    executable.write_text("")
    target = tmp_path / "setup.exe"
    target.write_bytes(b"inert")

    def runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert "-Offline" in command
        assert "-VerificationTime" in command
        return subprocess.CompletedProcess(command, 0, json.dumps(payload()), "")

    inspect_with_powershell(
        target,
        powershell_path=str(executable),
        verification_time="2026-01-01T00:00:00+00:00",
        offline=True,
        runner=runner,
    )


def test_rejects_invalid_json(tmp_path: Path) -> None:
    executable = tmp_path / "powershell.exe"
    executable.write_text("")
    target = tmp_path / "setup.exe"
    target.write_bytes(b"inert")

    def runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, "not-json", "")

    with pytest.raises(InspectionError, match="valid JSON"):
        inspect_with_powershell(target, powershell_path=str(executable), runner=runner)


def test_reports_nonzero_powershell_exit(tmp_path: Path) -> None:
    executable = tmp_path / "powershell.exe"
    executable.write_text("")
    target = tmp_path / "setup.exe"
    target.write_bytes(b"inert")

    def runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 9, "", "inspection failed")

    with pytest.raises(InspectionError, match="exit code 9"):
        inspect_with_powershell(target, powershell_path=str(executable), runner=runner)


def test_reports_timeout(tmp_path: Path) -> None:
    executable = tmp_path / "powershell.exe"
    executable.write_text("")
    target = tmp_path / "setup.exe"
    target.write_bytes(b"inert")

    def runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(command, 1)

    with pytest.raises(InspectionError, match="timed out"):
        inspect_with_powershell(target, powershell_path=str(executable), runner=runner)


def test_rejects_nonboolean_chain_status():
    from windows_software_authenticity_validator.powershell import _parse_result
    malformed = payload()
    malformed["certificate_chain_valid"] = "false"
    with pytest.raises(InspectionError, match="boolean"):
        _parse_result(malformed)
