from __future__ import annotations

import argparse
import json
import hashlib
import math
import re
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .downloader import DEFAULT_MAX_BYTES, download_file
from .errors import ValidatorError
from .models import DownloadResult, ValidationReport
from .policy import evaluate, operational_failure
from .portable import inspect_embedded_signatures, verified_rfc3161_time
from .powershell import inspect_with_powershell


def _sha256(value: str) -> str:
    normalized = value.strip().replace(" ", "").upper()
    if not re.fullmatch(r"[0-9A-F]{64}", normalized):
        raise argparse.ArgumentTypeError("expected SHA-256 must be exactly 64 hex characters")
    return normalized


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="software-authenticity-validator",
        description=(
            "Download Windows software without executing it and validate its "
            "Authenticode signature."
        ),
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("url", nargs="?", help="HTTPS software download URL")
    source.add_argument("--file", type=Path, help="Inspect an existing local file via a private inert copy")
    parser.add_argument(
        "--expected-sha256",
        type=_sha256,
        help="vendor-published SHA-256 value to compare",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="keep the downloaded file at this exact path (default: delete after inspection)",
    )
    parser.add_argument(
        "--max-mib",
        type=int,
        default=DEFAULT_MAX_BYTES // (1024 * 1024),
        help="maximum download size in MiB (default: 2048)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="download and inspection timeout in seconds (default: 120)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="disable explicit Windows chain revocation checks; always produces at least WARNING",
    )
    parser.add_argument(
        "--allow-http",
        action="store_true",
        help="allow unencrypted HTTP downloads; HTTPS is required by default",
    )
    parser.add_argument("--powershell", help="path or command name for PowerShell")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def _print_text(report: ValidationReport) -> None:
    print(f"Overall: {report.overall_status.value}")
    if report.final_url:
        print(f"URL: {report.final_url}")
    if report.file_name:
        print(f"File: {report.file_name} ({report.size_bytes} bytes)")
    if report.sha256:
        print(f"SHA-256: {report.sha256}")
    print()
    for check in report.checks:
        print(f"[{check.status.value}] {check.name}: {check.summary}")
        if check.name == "authenticode_signature":
            signer = check.details.get("windows_status")
            if signer:
                print(f"  Windows status: {signer}")
        if check.name == "certificate_chain":
            chain = check.details.get("chain") or []
            if chain:
                leaf = chain[0].get("certificate") or {}
                if leaf.get("subject"):
                    print(f"  Signer: {leaf['subject']}")
                if leaf.get("issuer"):
                    print(f"  Issuer: {leaf['issuer']}")
        if check.name == "signer_certificate_validity":
            certificate = check.details.get("signer_certificate") or {}
            if certificate.get("not_before") and certificate.get("not_after"):
                print(
                    "  Certificate validity: "
                    f"{certificate['not_before']} to {certificate['not_after']}"
                )
        if check.name == "rfc3161_timestamp":
            for timestamp in check.details.get("timestamps") or []:
                if timestamp.get("signing_time"):
                    print(
                        f"  {timestamp.get('kind', 'timestamp')}: "
                        f"{timestamp['signing_time']}"
                    )
            tsa = check.details.get("windows_timestamp_certificate") or {}
            if tsa.get("subject"):
                print(f"  Timestamp signer: {tsa['subject']}")
            if tsa.get("issuer"):
                print(f"  Timestamp issuer: {tsa['issuer']}")


def _emit(report: ValidationReport, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    else:
        _print_text(report)


def run(args: argparse.Namespace) -> ValidationReport:
    if args.max_mib <= 0:
        raise ValidatorError("--max-mib must be greater than zero.")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        raise ValidatorError("--timeout must be greater than zero.")

    temp_context: Optional[tempfile.TemporaryDirectory[str]] = None
    if args.file is not None and args.output is not None:
        raise ValidatorError("--output applies only to URL downloads.")
    if args.output is None:
        temp_context = tempfile.TemporaryDirectory(prefix="wsav-")
        destination = Path(temp_context.name)
        use_response_filename = True
    else:
        destination = args.output
        use_response_filename = False

    try:
        if args.file is not None:
            source = args.file.resolve(strict=True)
            if not source.is_file():
                raise ValidatorError("--file must point to a regular file.")
            copy = destination / source.name
            digest = hashlib.sha256()
            size = 0
            with source.open("rb") as inp, copy.open("xb") as out:
                while chunk := inp.read(1024 * 1024):
                    size += len(chunk)
                    if size > args.max_mib * 1024 * 1024:
                        raise ValidatorError("Local file exceeded the configured size limit.")
                    digest.update(chunk)
                    out.write(chunk)
            if not size:
                raise ValidatorError("Local file is empty.")
            download = DownloadResult(source.as_uri(), source.as_uri(), copy, size, digest.hexdigest().upper())
        else:
            download = download_file(
                args.url,
                destination,
                use_response_filename=use_response_filename,
                max_bytes=args.max_mib * 1024 * 1024,
                timeout=args.timeout,
                allow_http=args.allow_http,
            )
        portable = inspect_embedded_signatures(download.path)
        timestamp_time = verified_rfc3161_time(portable)
        native = inspect_with_powershell(
            download.path,
            powershell_path=args.powershell,
            verification_time=timestamp_time,
            offline=args.offline,
            timeout=args.timeout,
        )
        return evaluate(
            download,
            native,
            portable,
            expected_sha256=args.expected_sha256,
            offline=args.offline,
            allow_http=args.allow_http,
        )
    finally:
        if temp_context is not None:
            temp_context.cleanup()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    identifier = args.url if args.url is not None else str(args.file)
    try:
        report = run(args)
    except ValidatorError as exc:
        report = operational_failure(identifier, str(exc))
    except OSError as exc:
        report = operational_failure(identifier, f"File or system operation failed: {exc}")
    except KeyboardInterrupt:
        report = operational_failure(identifier, "Operation cancelled by user.")
    _emit(report, args.json)
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
