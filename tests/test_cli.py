import json

import pytest

from windows_software_authenticity_validator.cli import _sha256, main


def test_sha256_argument_normalizes_case() -> None:
    assert _sha256("ab" * 32) == "AB" * 32


def test_sha256_argument_rejects_bad_value() -> None:
    with pytest.raises(Exception, match="64 hex"):
        _sha256("not-a-hash")


def test_operational_error_is_structured_json(capsys) -> None:
    exit_code = main(["ftp://example.test/setup.exe", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 2
    assert payload["overall_status"] == "FAIL"
    assert payload["checks"][0]["name"] == "operation"
