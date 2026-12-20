from __future__ import annotations

from dataclasses import asdict
import re
from urllib.parse import urlsplit
from typing import Optional

from .models import (
    CheckResult,
    DownloadResult,
    NativeInspectionResult,
    PortableInspectionResult,
    Status,
    ValidationReport,
)


def _signature_details(portable: PortableInspectionResult) -> list[dict[str, object]]:
    return [asdict(signature) for signature in portable.signatures]


def evaluate(
    download: DownloadResult,
    native: NativeInspectionResult,
    portable: PortableInspectionResult,
    *,
    expected_sha256: Optional[str] = None,
    offline: bool = False,
    allow_http: bool = False,
) -> ValidationReport:
    checks: list[CheckResult] = [
        CheckResult(
            name="download",
            status=Status.PASS,
            summary=("Local file copied as inert bytes; it was not executed." if download.requested_url.startswith("file:") else "File downloaded as inert bytes; it was not executed."),
            details={"size_bytes": download.size_bytes, "final_url": download.final_url},
        )
    ]

    if allow_http or any(urlsplit(url).scheme == "http" for url in (download.requested_url, download.final_url)):
        checks.append(CheckResult(name="transport_security", status=Status.WARNING,
                                  summary="Unencrypted HTTP was permitted; download provenance is weaker."))

    hashes_agree = bool(re.fullmatch(r"[0-9A-Fa-f]{64}", download.sha256)) and download.sha256.upper() == native.sha256.upper()
    expected_matches = (
        expected_sha256 is None
        or download.sha256.upper() == expected_sha256.upper()
    )
    hash_status = Status.PASS if hashes_agree and expected_matches else Status.FAIL
    if not hashes_agree:
        hash_summary = "Python and PowerShell calculated different SHA-256 values."
    elif not expected_matches:
        hash_summary = "Calculated SHA-256 does not match the expected value."
    elif expected_sha256:
        hash_summary = "Python, PowerShell, and the expected SHA-256 agree."
    else:
        hash_summary = "Python and PowerShell independently calculated the same SHA-256."
    checks.append(
        CheckResult(
            name="sha256",
            status=hash_status,
            summary=hash_summary,
            details={
                "python": download.sha256,
                "powershell": native.sha256,
                "expected": expected_sha256,
                "expected_value_supplied": expected_sha256 is not None,
            },
        )
    )

    if not portable.supported:
        checks.append(
            CheckResult(
                name="embedded_authenticode_digest",
                status=Status.FAIL,
                summary="No supported embedded Authenticode structure could be inspected.",
                details={"error": portable.error},
            )
        )
    elif not portable.signatures:
        checks.append(
            CheckResult(
                name="embedded_authenticode_digest",
                status=Status.FAIL,
                summary="The file contains no embedded Authenticode signature.",
            )
        )
    else:
        digest_ok = all(signature.digest_match for signature in portable.signatures)
        checks.append(
            CheckResult(
                name="embedded_authenticode_digest",
                status=Status.PASS if digest_ok else Status.FAIL,
                summary=(
                    "Every calculated Authenticode image digest matches its embedded digest."
                    if digest_ok
                    else "At least one calculated Authenticode image digest does not match."
                ),
                details={
                    "file_type": portable.file_type,
                    "signatures": _signature_details(portable),
                },
            )
        )

    portable_crypto_ok = bool(portable.signatures) and all(
        signature.cryptographically_valid for signature in portable.signatures
    )
    native_ok = native.signature_status.casefold() == "valid" and native.signature_type.casefold() == "authenticode"
    signature_ok = portable.supported and portable_crypto_ok and native_ok
    checks.append(
        CheckResult(
            name="authenticode_signature",
            status=Status.PASS if signature_ok else Status.FAIL,
            summary=(
                "Native Windows trust and strict embedded-signature verification passed."
                if signature_ok
                else "Authenticode signature verification did not pass every engine."
            ),
            details={
                "windows_status": native.signature_status,
                "windows_signature_type": native.signature_type,
                "windows_message": native.signature_status_message,
                "embedded_signatures_cryptographically_valid": portable_crypto_ok,
            },
        )
    )

    chain_ok = native.certificate_chain_valid is True and native.signer_certificate is not None and bool(native.certificate_chain)
    checks.append(
        CheckResult(
            name="certificate_chain",
            status=Status.PASS if chain_ok else Status.FAIL,
            summary=(
                "Windows built the signer certificate chain to a trusted root."
                if chain_ok
                else "Windows could not build a valid signer certificate chain."
            ),
            details={
                "revocation_mode": native.revocation_mode,
                "verification_time": native.verification_time,
                "chain_status": native.certificate_chain_status,
                "chain": native.certificate_chain,
            },
        )
    )

    cert_valid = native.certificate_valid_at_verification_time is True
    checks.append(
        CheckResult(
            name="signer_certificate_validity",
            status=Status.PASS if cert_valid else Status.FAIL,
            summary=(
                "Signer certificate was within its validity period at the verification time."
                if cert_valid
                else "Signer certificate was not valid at the verification time."
            ),
            details={
                "verification_time": native.verification_time,
                "signer_certificate": native.signer_certificate,
            },
        )
    )

    timestamps = [signature.timestamp for signature in portable.signatures]
    if timestamps and all(timestamp.valid_rfc3161 for timestamp in timestamps):
        timestamp_status = Status.PASS
        timestamp_summary = "Every embedded signature has a valid RFC 3161 timestamp token."
    elif any(timestamp.kind == "RFC3161" and not timestamp.valid_rfc3161 for timestamp in timestamps):
        timestamp_status = Status.FAIL
        timestamp_summary = "At least one RFC 3161 timestamp token is invalid."
    else:
        timestamp_status = Status.WARNING
        timestamp_summary = "A valid RFC 3161 timestamp is not present on every signature."
    checks.append(
        CheckResult(
            name="rfc3161_timestamp",
            status=timestamp_status,
            summary=timestamp_summary,
            details={
                "timestamps": [asdict(timestamp) for timestamp in timestamps],
                "windows_timestamp_certificate": native.timestamp_certificate,
            },
        )
    )

    if len(portable.signatures) > 1:
        checks.append(CheckResult(name="multi_signature_scope", status=Status.WARNING,
                                  summary="Windows reports one selected signer; online chain validation is not independently demonstrated for every embedded signer."))

    if offline:
        checks.append(
            CheckResult(
                name="revocation_checking",
                status=Status.WARNING,
                summary="Certificate revocation checking was disabled by request.",
            )
        )
    else:
        checks.append(
            CheckResult(
                name="revocation_checking",
                status=Status.PASS if chain_ok and native.revocation_mode == "Online" else Status.FAIL,
                summary=(
                    "Windows certificate-chain validation used online revocation checking."
                    if chain_ok and native.revocation_mode == "Online"
                    else "Online certificate-chain or revocation validation did not pass."
                ),
            )
        )

    return ValidationReport(
        requested_url=download.requested_url,
        final_url=download.final_url,
        file_name=download.path.name,
        size_bytes=download.size_bytes,
        sha256=download.sha256,
        checks=checks,
    )


def operational_failure(url: str, message: str) -> ValidationReport:
    return ValidationReport(
        requested_url=url,
        final_url=None,
        file_name=None,
        size_bytes=None,
        sha256=None,
        checks=[
            CheckResult(
                name="operation",
                status=Status.FAIL,
                summary=message,
            )
        ],
    )
