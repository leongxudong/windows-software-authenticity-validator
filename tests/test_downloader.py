from __future__ import annotations

import hashlib
from io import BytesIO
from pathlib import Path

import pytest

from windows_software_authenticity_validator.downloader import download_file, safe_filename
from windows_software_authenticity_validator.errors import DownloadError


class FakeResponse:
    def __init__(self, data: bytes, url: str, headers: dict[str, str] | None = None):
        self._stream = BytesIO(data)
        self._url = url
        self.headers = headers or {}

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class FakeOpener:
    def __init__(self, response: FakeResponse):
        self.response = response

    def open(self, request: object, timeout: float) -> FakeResponse:
        return self.response


def test_safe_filename_uses_url_path() -> None:
    assert safe_filename("https://example.test/download/My%20Setup.exe") == "My Setup.exe"


def test_safe_filename_sanitizes_content_disposition() -> None:
    headers = {"Content-Disposition": 'attachment; filename="../setup:bad.exe"'}
    assert safe_filename("https://example.test/x", headers) == "setup_bad.exe"


def test_safe_filename_avoids_windows_reserved_name() -> None:
    assert safe_filename("https://example.test/CON") == "_CON"


def test_rejects_http_by_default(tmp_path: Path) -> None:
    with pytest.raises(DownloadError, match="Only HTTPS"):
        download_file("http://example.test/file.exe", tmp_path / "file.exe")


def test_rejects_embedded_credentials(tmp_path: Path) -> None:
    with pytest.raises(DownloadError, match="Credentials"):
        download_file("https://user:pass@example.test/file.exe", tmp_path / "file.exe")


def test_downloads_and_hashes_bytes(tmp_path: Path) -> None:
    data = b"inert installer bytes"
    response = FakeResponse(
        data,
        "https://cdn.example.test/setup.exe",
        {"Content-Length": str(len(data))},
    )
    result = download_file(
        "https://example.test/setup.exe",
        tmp_path / "setup.exe",
        opener=FakeOpener(response),
    )
    assert result.path.read_bytes() == data
    assert result.sha256 == hashlib.sha256(data).hexdigest().upper()
    assert result.final_url == "https://cdn.example.test/setup.exe"


def test_uses_response_filename_when_requested(tmp_path: Path) -> None:
    response = FakeResponse(
        b"msi bytes",
        "https://cdn.example.test/download",
        {"Content-Disposition": 'attachment; filename="vendor-setup.msi"'},
    )
    result = download_file(
        "https://example.test/download",
        tmp_path,
        use_response_filename=True,
        opener=FakeOpener(response),
    )
    assert result.path == tmp_path / "vendor-setup.msi"
    assert result.path.read_bytes() == b"msi bytes"


def test_refuses_existing_destination(tmp_path: Path) -> None:
    destination = tmp_path / "setup.exe"
    destination.write_bytes(b"keep me")
    response = FakeResponse(b"replacement", "https://example.test/setup.exe")
    with pytest.raises(DownloadError, match="overwrite"):
        download_file(
            "https://example.test/setup.exe",
            destination,
            opener=FakeOpener(response),
        )
    assert destination.read_bytes() == b"keep me"


def test_rejects_announced_oversized_download(tmp_path: Path) -> None:
    response = FakeResponse(
        b"small",
        "https://example.test/setup.exe",
        {"Content-Length": "1000"},
    )
    with pytest.raises(DownloadError, match="larger"):
        download_file(
            "https://example.test/setup.exe",
            tmp_path / "setup.exe",
            max_bytes=10,
            opener=FakeOpener(response),
        )


def test_rejects_stream_that_exceeds_limit_and_removes_partial(tmp_path: Path) -> None:
    response = FakeResponse(b"12345678901", "https://example.test/setup.exe")
    destination = tmp_path / "setup.exe"
    with pytest.raises(DownloadError, match="exceeded"):
        download_file(
            "https://example.test/setup.exe",
            destination,
            max_bytes=10,
            opener=FakeOpener(response),
        )
    assert not destination.exists()
    assert not (tmp_path / "setup.exe.part").exists()


def test_rejects_https_to_http_final_url(tmp_path: Path) -> None:
    response = FakeResponse(b"data", "http://cdn.example.test/setup.exe")
    with pytest.raises(DownloadError, match="Only HTTPS"):
        download_file(
            "https://example.test/setup.exe",
            tmp_path / "setup.exe",
            opener=FakeOpener(response),
        )
