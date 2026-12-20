from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional


class Status(str, Enum):
    PASS = "PASS"
    WARNING = "WARNING"
    FAIL = "FAIL"

    @property
    def severity(self) -> int:
        return {Status.PASS: 0, Status.WARNING: 1, Status.FAIL: 2}[self]


@dataclass(frozen=True)
class DownloadResult:
    requested_url: str
    final_url: str
    path: Path
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class TimestampResult:
    kind: str
    present: bool
    signing_time: Optional[str] = None
    imprint_match: Optional[bool] = None
    cryptographically_valid: Optional[bool] = None
    error: Optional[str] = None

    @property
    def valid_rfc3161(self) -> bool:
        return (
            self.kind == "RFC3161"
            and self.present is True
            and bool(self.signing_time)
            and self.imprint_match is True
            and self.cryptographically_valid is True
        )


@dataclass(frozen=True)
class EmbeddedSignatureResult:
    index: int
    digest_algorithm: str
    embedded_digest: str
    calculated_digest: str
    digest_match: bool
    cryptographically_valid: bool
    verification_error: Optional[str]
    timestamp: TimestampResult


@dataclass(frozen=True)
class PortableInspectionResult:
    supported: bool
    file_type: Optional[str]
    signatures: list[EmbeddedSignatureResult] = field(default_factory=list)
    error: Optional[str] = None


@dataclass(frozen=True)
class NativeInspectionResult:
    sha256: str
    signature_status: str
    signature_status_message: str
    signer_certificate: Optional[dict[str, Any]]
    timestamp_certificate: Optional[dict[str, Any]]
    certificate_chain_valid: bool
    certificate_chain_status: list[dict[str, str]]
    certificate_chain: list[dict[str, Any]]
    certificate_valid_at_verification_time: Optional[bool]
    verification_time: str
    revocation_mode: str
    signature_type: str = "Unknown"


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    summary: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["status"] = self.status.value
        return value


@dataclass(frozen=True)
class ValidationReport:
    requested_url: str
    final_url: Optional[str]
    file_name: Optional[str]
    size_bytes: Optional[int]
    sha256: Optional[str]
    checks: list[CheckResult]

    @property
    def overall_status(self) -> Status:
        return max(self.checks, key=lambda item: item.status.severity).status

    @property
    def exit_code(self) -> int:
        return {
            Status.PASS: 0,
            Status.WARNING: 1,
            Status.FAIL: 2,
        }[self.overall_status]

    def to_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status.value,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "file_name": self.file_name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "checks": [check.to_dict() for check in self.checks],
        }
