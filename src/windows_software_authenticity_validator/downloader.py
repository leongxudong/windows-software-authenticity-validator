from __future__ import annotations

import hashlib
import os
import re
import math
import tempfile
import http.client
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message
from pathlib import Path
from typing import Any, Optional

from .errors import DownloadError
from .models import DownloadResult

CHUNK_SIZE = 1024 * 1024
DEFAULT_MAX_BYTES = 2 * 1024 * 1024 * 1024
USER_AGENT = "windows-software-authenticity-validator/0.1"
_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_http: bool = False):
        super().__init__()
        self.allow_http = allow_http

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _validate_url(newurl, allow_http=self.allow_http)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_url(url: str, *, allow_http: bool) -> None:
    try:
        parsed = urllib.parse.urlparse(url)
        _ = parsed.port
    except ValueError as exc:
        raise DownloadError("Invalid download URL.") from exc
    allowed = {"https"}
    if allow_http:
        allowed.add("http")
    if parsed.scheme.lower() not in allowed:
        schemes = "HTTPS or HTTP" if allow_http else "HTTPS"
        raise DownloadError(f"Only {schemes} download URLs are accepted.")
    if not parsed.hostname:
        raise DownloadError("The download URL must contain a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise DownloadError("Credentials embedded in download URLs are not accepted.")


def _filename_from_headers(headers: Any) -> Optional[str]:
    raw = headers.get("Content-Disposition") if headers is not None else None
    if not raw:
        return None
    message = Message()
    message["Content-Disposition"] = raw
    return message.get_filename()


def safe_filename(url: str, headers: Any = None) -> str:
    candidate = _filename_from_headers(headers)
    if not candidate:
        candidate = Path(urllib.parse.unquote(urllib.parse.urlparse(url).path)).name
    candidate = (candidate or "downloaded-software.bin").replace("\\", "/").rsplit("/", 1)[-1]
    candidate = re.sub(r"[^A-Za-z0-9._()\- ]", "_", candidate).strip(" .")
    if not candidate:
        candidate = "downloaded-software.bin"
    stem = candidate.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        candidate = f"_{candidate}"
    return candidate[:180]


def download_file(
    url: str,
    destination: Path,
    *,
    use_response_filename: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = 60.0,
    allow_http: bool = False,
    opener: Any = None,
) -> DownloadResult:
    """Download *url* as inert bytes and calculate SHA-256 while streaming."""
    _validate_url(url, allow_http=allow_http)
    if not math.isfinite(timeout) or timeout <= 0:
        raise DownloadError("Timeout must be finite and positive.")
    if max_bytes <= 0:
        raise DownloadError("The maximum download size must be greater than zero.")

    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if opener is None:
        opener = urllib.request.build_opener(SafeRedirectHandler(allow_http))

    try:
        response = opener.open(request, timeout=timeout)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise DownloadError(f"Download failed: {exc}") from exc

    with response:
        final_url = response.geturl()
        _validate_url(final_url, allow_http=allow_http)
        if use_response_filename:
            destination = Path(destination) / safe_filename(final_url, response.headers)
        content_length = response.headers.get("Content-Length")
        announced_size = None
        if content_length:
            try:
                announced_size = int(content_length)
            except ValueError as exc:
                raise DownloadError("Invalid Content-Length.") from exc
            if announced_size < 0:
                raise DownloadError("Invalid Content-Length.")
            if announced_size > max_bytes:
                raise DownloadError(
                    f"Download is larger than the configured limit of {max_bytes} bytes."
                )

        destination = Path(destination)
        if destination.exists():
            raise DownloadError(f"Refusing to overwrite existing path: {destination}")
        digest = hashlib.sha256()
        size = 0
        partial_path = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            # Create our own unique temporary file. An atomic hard link publishes a
            # complete file only if the destination does not already exist.
            with tempfile.NamedTemporaryFile(mode="wb", prefix=".wsav-", suffix=".part",
                                             dir=destination.parent, delete=False) as output:
                partial_path = Path(output.name)
                while True:
                    chunk = response.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise DownloadError(
                            f"Download exceeded the configured limit of {max_bytes} bytes."
                        )
                    digest.update(chunk)
                    output.write(chunk)
            if size == 0 or (announced_size is not None and size != announced_size):
                raise DownloadError("Download was empty or truncated (Content-Length mismatch).")
            try:
                os.link(partial_path, destination)
            except FileExistsError as exc:
                raise DownloadError(f"Refusing to overwrite existing path: {destination}") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise DownloadError(f"Could not safely save the download: {exc}") from exc
        finally:
            if partial_path is not None:
                partial_path.unlink(missing_ok=True)

    return DownloadResult(
        requested_url=url,
        final_url=final_url,
        path=destination,
        size_bytes=size,
        sha256=digest.hexdigest().upper(),
    )
