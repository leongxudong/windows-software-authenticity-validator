from dataclasses import replace

from windows_software_authenticity_validator.models import PortableInspectionResult
from windows_software_authenticity_validator.portable import verified_rfc3161_time


def test_returns_verified_timestamp(portable) -> None:
    assert verified_rfc3161_time(portable) == "2026-01-01T00:00:00+00:00"


def test_returns_none_without_signatures() -> None:
    result = PortableInspectionResult(supported=True, file_type="SignedPeFile")
    assert verified_rfc3161_time(result) is None


def test_returns_none_for_invalid_timestamp(portable, timestamp) -> None:
    signature = replace(
        portable.signatures[0],
        timestamp=replace(timestamp, cryptographically_valid=False),
    )
    assert verified_rfc3161_time(replace(portable, signatures=[signature])) is None
