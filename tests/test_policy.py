from __future__ import annotations

from dataclasses import replace

from windows_software_authenticity_validator.models import (
    PortableInspectionResult,
    Status,
    TimestampResult,
)
from windows_software_authenticity_validator.policy import evaluate


def by_name(report: object, name: str) -> object:
    return next(check for check in report.checks if check.name == name)


def test_clean_result_passes(download, native, portable) -> None:
    report = evaluate(download, native, portable)
    assert report.overall_status is Status.PASS
    assert report.exit_code == 0


def test_missing_timestamp_warns(download, native, portable) -> None:
    signature = replace(
        portable.signatures[0],
        timestamp=TimestampResult(kind="NONE", present=False),
    )
    report = evaluate(download, native, replace(portable, signatures=[signature]))
    assert by_name(report, "rfc3161_timestamp").status is Status.WARNING
    assert report.overall_status is Status.WARNING


def test_legacy_timestamp_warns(download, native, portable) -> None:
    signature = replace(
        portable.signatures[0],
        timestamp=TimestampResult(
            kind="LEGACY_AUTHENTICODE",
            present=True,
            signing_time="2026-01-01T00:00:00Z",
        ),
    )
    report = evaluate(download, native, replace(portable, signatures=[signature]))
    assert by_name(report, "rfc3161_timestamp").status is Status.WARNING


def test_invalid_rfc3161_timestamp_fails(download, native, portable, timestamp) -> None:
    signature = replace(
        portable.signatures[0],
        timestamp=replace(timestamp, imprint_match=False),
    )
    report = evaluate(download, native, replace(portable, signatures=[signature]))
    assert by_name(report, "rfc3161_timestamp").status is Status.FAIL
    assert report.overall_status is Status.FAIL


def test_embedded_digest_mismatch_fails(download, native, portable) -> None:
    signature = replace(portable.signatures[0], digest_match=False)
    report = evaluate(download, native, replace(portable, signatures=[signature]))
    assert by_name(report, "embedded_authenticode_digest").status is Status.FAIL


def test_native_signature_failure_fails(download, native, portable) -> None:
    report = evaluate(
        download,
        replace(native, signature_status="HashMismatch"),
        portable,
    )
    assert by_name(report, "authenticode_signature").status is Status.FAIL


def test_strict_signature_failure_fails(download, native, portable) -> None:
    signature = replace(portable.signatures[0], cryptographically_valid=False)
    report = evaluate(download, native, replace(portable, signatures=[signature]))
    assert by_name(report, "authenticode_signature").status is Status.FAIL


def test_chain_failure_fails(download, native, portable) -> None:
    report = evaluate(download, replace(native, certificate_chain_valid=False), portable)
    assert by_name(report, "certificate_chain").status is Status.FAIL


def test_certificate_date_failure_fails(download, native, portable) -> None:
    report = evaluate(
        download,
        replace(native, certificate_valid_at_verification_time=False),
        portable,
    )
    assert by_name(report, "signer_certificate_validity").status is Status.FAIL


def test_expected_sha_mismatch_fails(download, native, portable) -> None:
    report = evaluate(download, native, portable, expected_sha256="D" * 64)
    assert by_name(report, "sha256").status is Status.FAIL


def test_independent_sha_mismatch_fails(download, native, portable) -> None:
    report = evaluate(download, replace(native, sha256="E" * 64), portable)
    assert by_name(report, "sha256").status is Status.FAIL


def test_offline_mode_warns(download, native, portable) -> None:
    report = evaluate(
        download,
        replace(native, revocation_mode="NoCheck"),
        portable,
        offline=True,
    )
    assert by_name(report, "revocation_checking").status is Status.WARNING
    assert report.overall_status is Status.WARNING


def test_unsupported_file_fails(download, native) -> None:
    unsupported = PortableInspectionResult(
        supported=False,
        file_type=None,
        error="unsupported",
    )
    report = evaluate(download, native, unsupported)
    assert by_name(report, "embedded_authenticode_digest").status is Status.FAIL


def test_catalog_signature_cannot_pass(download, native, portable):
    report = evaluate(download, replace(native, signature_type="Catalog"), portable)
    assert by_name(report, "authenticode_signature").status is Status.FAIL


def test_missing_online_revocation_evidence_fails(download, native, portable):
    report = evaluate(download, replace(native, revocation_mode="NoCheck"), portable)
    assert by_name(report, "revocation_checking").status is Status.FAIL


def test_http_permission_warns(download, native, portable):
    report = evaluate(download, native, portable, allow_http=True)
    assert by_name(report, "transport_security").status is Status.WARNING


def test_multiple_signatures_warn(download, native, portable):
    report = evaluate(download, native, replace(portable, signatures=portable.signatures * 2))
    assert report.overall_status is Status.WARNING
