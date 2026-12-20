from __future__ import annotations

import hmac
from pathlib import Path
from typing import Any

from .models import (
    EmbeddedSignatureResult,
    PortableInspectionResult,
    TimestampResult,
)


def _iso_datetime(value: Any) -> str:
    return value.isoformat()


def inspect_embedded_signatures(path: Path) -> PortableInspectionResult:
    """Inspect embedded PE/MSI signatures without loading or executing the file."""
    try:
        from signify.authenticode import AuthenticodeFile, TRUSTED_CERTIFICATE_STORE
        from signify.authenticode.tsp import RFC3161SignedData
    except Exception as exc:
        return PortableInspectionResult(
            supported=False,
            file_type=None,
            error=f"The Signify inspection engine could not be loaded: {exc}",
        )

    try:
        with Path(path).open("rb") as stream:
            signed_file = AuthenticodeFile.from_stream(stream)
            signatures = list(
                signed_file.iter_embedded_signatures(
                    include_nested=True,
                    ignore_parse_errors=False,
                )
            )
            results: list[EmbeddedSignatureResult] = []
            for index, signature in enumerate(signatures, start=1):
                algorithm = signature.indirect_data.digest_algorithm
                algorithm_name = algorithm().name.upper().replace("-", "")
                embedded = signature.indirect_data.digest
                calculated = signed_file.get_fingerprint(algorithm)

                counter = signature.signer_info.countersigner
                if counter is None:
                    timestamp = TimestampResult(kind="NONE", present=False)
                elif isinstance(counter, RFC3161SignedData):
                    imprint_match = counter.check_message_digest(
                        signature.signer_info.encrypted_digest
                    )
                    timestamp_error = None
                    try:
                        chains = list(
                            counter.verify(
                                trusted_certificate_store=TRUSTED_CERTIFICATE_STORE,
                                verification_context_kwargs={
                                    "timestamp": counter.signing_time
                                },
                            )
                        )
                        timestamp_valid = bool(chains)
                    except Exception as exc:
                        timestamp_valid = False
                        timestamp_error = str(exc)
                    timestamp = TimestampResult(
                        kind="RFC3161",
                        present=True,
                        signing_time=_iso_datetime(counter.signing_time),
                        imprint_match=imprint_match,
                        cryptographically_valid=timestamp_valid,
                        error=timestamp_error,
                    )
                else:
                    timestamp = TimestampResult(
                        kind="LEGACY_AUTHENTICODE",
                        present=True,
                        signing_time=(
                            _iso_datetime(counter.signing_time)
                            if counter.signing_time is not None
                            else None
                        ),
                    )

                verification_error = None
                try:
                    chains = list(
                        signed_file.verify_signature(
                            signature,
                            expected_hashes={algorithm().name: calculated},
                            strict_validation=True,
                            countersignature_mode="strict",
                        )[2]
                    )
                    signature_valid = bool(chains)
                except Exception as exc:
                    signature_valid = False
                    verification_error = str(exc)

                results.append(
                    EmbeddedSignatureResult(
                        index=index,
                        digest_algorithm=algorithm_name,
                        embedded_digest=embedded.hex().upper(),
                        calculated_digest=calculated.hex().upper(),
                        digest_match=hmac.compare_digest(embedded, calculated),
                        cryptographically_valid=signature_valid,
                        verification_error=verification_error,
                        timestamp=timestamp,
                    )
                )

            return PortableInspectionResult(
                supported=True,
                file_type=type(signed_file).__name__,
                signatures=results,
            )
    except Exception as exc:
        return PortableInspectionResult(
            supported=False,
            file_type=None,
            error=f"Unsupported file or unparseable Authenticode data: {exc}",
        )


def verified_rfc3161_time(result: PortableInspectionResult) -> str | None:
    """Return a common verified RFC 3161 time, if every signature has one."""
    if not result.signatures:
        return None
    timestamps = [signature.timestamp for signature in result.signatures]
    if not all(timestamp.valid_rfc3161 for timestamp in timestamps):
        return None
    values = {timestamp.signing_time for timestamp in timestamps}
    return values.pop() if len(values) == 1 else None
