from windows_software_authenticity_validator.models import (
    CheckResult,
    Status,
    ValidationReport,
)


def test_overall_status_uses_most_severe_check() -> None:
    report = ValidationReport(
        requested_url="https://example.test/file.exe",
        final_url=None,
        file_name=None,
        size_bytes=None,
        sha256=None,
        checks=[
            CheckResult("one", Status.PASS, "ok"),
            CheckResult("two", Status.WARNING, "caution"),
            CheckResult("three", Status.FAIL, "bad"),
        ],
    )
    assert report.overall_status is Status.FAIL
    assert report.exit_code == 2


def test_report_serializes_enum_as_text() -> None:
    report = ValidationReport(
        requested_url="https://example.test/file.exe",
        final_url=None,
        file_name=None,
        size_bytes=None,
        sha256=None,
        checks=[CheckResult("one", Status.PASS, "ok")],
    )
    assert report.to_dict()["overall_status"] == "PASS"
    assert report.to_dict()["checks"][0]["status"] == "PASS"
