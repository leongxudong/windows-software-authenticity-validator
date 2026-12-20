from __future__ import annotations

import json
import re
import shutil
import subprocess
from importlib.resources import as_file, files
from pathlib import Path
from typing import Any, Callable, Optional

from .errors import InspectionError
from .models import NativeInspectionResult


def resolve_powershell(explicit_path: Optional[str] = None) -> str:
    if explicit_path:
        resolved = shutil.which(explicit_path)
        if resolved:
            return resolved
        candidate = Path(explicit_path)
        if candidate.is_file():
            return str(candidate)
        raise InspectionError(f"PowerShell executable was not found: {explicit_path}")

    for candidate in ("pwsh.exe", "powershell.exe", "pwsh", "powershell"):
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
    raise InspectionError(
        "PowerShell was not found. Run this tool on Windows with Windows PowerShell "
        "5.1 or PowerShell 7 installed."
    )


def _parse_result(payload: dict[str, Any]) -> NativeInspectionResult:
    try:
        if not isinstance(payload["sha256"], str) or not re.fullmatch(r"[0-9A-Fa-f]{64}", payload["sha256"]):
            raise ValueError("invalid SHA-256")
        if type(payload["certificate_chain_valid"]) is not bool:
            raise ValueError("certificate_chain_valid must be boolean")
        if payload.get("certificate_valid_at_verification_time") is not None and type(payload["certificate_valid_at_verification_time"]) is not bool:
            raise ValueError("certificate_valid_at_verification_time must be boolean or null")
        for key in ("certificate_chain", "certificate_chain_status"):
            if not isinstance(payload.get(key), list) or any(not isinstance(x, dict) for x in payload[key]):
                raise ValueError(f"{key} must be an array of objects")
        for key in ("signer_certificate", "timestamp_certificate"):
            if payload.get(key) is not None and not isinstance(payload[key], dict):
                raise ValueError(f"{key} must be an object or null")
        return NativeInspectionResult(
            sha256=str(payload["sha256"]).upper(),
            signature_status=str(payload["signature_status"]),
            signature_status_message=str(payload["signature_status_message"]),
            signer_certificate=payload.get("signer_certificate"),
            timestamp_certificate=payload.get("timestamp_certificate"),
            certificate_chain_valid=payload["certificate_chain_valid"],
            certificate_chain_status=list(payload.get("certificate_chain_status") or []),
            certificate_chain=list(payload.get("certificate_chain") or []),
            certificate_valid_at_verification_time=payload.get(
                "certificate_valid_at_verification_time"
            ),
            verification_time=str(payload["verification_time"]),
            revocation_mode=str(payload["revocation_mode"]),
            signature_type=str(payload.get("signature_type", "Unknown")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise InspectionError(f"PowerShell returned an incomplete result: {exc}") from exc


def inspect_with_powershell(
    path: Path,
    *,
    powershell_path: Optional[str] = None,
    verification_time: Optional[str] = None,
    offline: bool = False,
    timeout: float = 120.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> NativeInspectionResult:
    executable = resolve_powershell(powershell_path)
    resource = files("windows_software_authenticity_validator").joinpath(
        "scripts/Inspect-Authenticode.ps1"
    )
    with as_file(resource) as script_path:
        command = [
            executable,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script_path),
            "-FilePath",
            str(Path(path).resolve()),
        ]
        if verification_time:
            command.extend(["-VerificationTime", verification_time])
        if offline:
            command.append("-Offline")
        try:
            completed = runner(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8-sig",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise InspectionError("PowerShell inspection timed out.") from exc
        except OSError as exc:
            raise InspectionError(f"PowerShell could not be started: {exc}") from exc

    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise InspectionError(
            f"PowerShell inspection failed with exit code {completed.returncode}: {detail}"
        )
    try:
        payload = json.loads(completed.stdout.strip())
    except json.JSONDecodeError as exc:
        raise InspectionError("PowerShell did not return valid JSON.") from exc
    if not isinstance(payload, dict):
        raise InspectionError("PowerShell returned an unexpected JSON value.")
    return _parse_result(payload)
