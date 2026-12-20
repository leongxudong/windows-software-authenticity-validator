from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from windows_software_authenticity_validator.models import (
    DownloadResult,
    EmbeddedSignatureResult,
    NativeInspectionResult,
    PortableInspectionResult,
    TimestampResult,
)


@pytest.fixture
def download(tmp_path: Path) -> DownloadResult:
    path = tmp_path / "setup.exe"
    path.write_bytes(b"inert test bytes")
    return DownloadResult(
        requested_url="https://example.test/setup.exe",
        final_url="https://cdn.example.test/setup.exe",
        path=path,
        size_bytes=len(b"inert test bytes"),
        sha256="A" * 64,
    )


@pytest.fixture
def timestamp() -> TimestampResult:
    return TimestampResult(
        kind="RFC3161",
        present=True,
        signing_time="2026-01-01T00:00:00+00:00",
        imprint_match=True,
        cryptographically_valid=True,
    )


@pytest.fixture
def portable(timestamp: TimestampResult) -> PortableInspectionResult:
    return PortableInspectionResult(
        supported=True,
        file_type="SignedPeFile",
        signatures=[
            EmbeddedSignatureResult(
                index=1,
                digest_algorithm="SHA256",
                embedded_digest="B" * 64,
                calculated_digest="B" * 64,
                digest_match=True,
                cryptographically_valid=True,
                verification_error=None,
                timestamp=timestamp,
            )
        ],
    )


@pytest.fixture
def native() -> NativeInspectionResult:
    certificate: dict[str, Any] = {
        "subject": "CN=Example Software Publisher",
        "issuer": "CN=Example Code Signing CA",
        "thumbprint": "C" * 40,
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    }
    return NativeInspectionResult(
        sha256="A" * 64,
        signature_status="Valid",
        signature_status_message="Signature verified.",
        signer_certificate=certificate,
        timestamp_certificate={"subject": "CN=Example TSA"},
        certificate_chain_valid=True,
        certificate_chain_status=[],
        certificate_chain=[{"certificate": certificate, "status": []}],
        certificate_valid_at_verification_time=True,
        verification_time="2026-01-01T00:00:00Z",
        revocation_mode="Online",
        signature_type="Authenticode",
    )
