# Windows Software Authenticity Validator

[![tests](https://github.com/leongxudong/windows-software-authenticity-validator/actions/workflows/tests.yml/badge.svg)](https://github.com/leongxudong/windows-software-authenticity-validator/actions/workflows/tests.yml)

**v0.2 · Alpha**

A defensive Windows command-line tool for inspecting a software download before
installation. Give it a direct download URL and it will:

1. require HTTPS by default and download the file as inert bytes;
2. calculate SHA-256 independently in Python and PowerShell;
3. ask Windows to validate the Authenticode signature and signer certificate chain;
4. report signer, issuer, certificate dates, chain status, and revocation mode;
5. recalculate the Authenticode image digest and compare it with the embedded digest;
6. detect an RFC 3161 token, validate its CMS signature and certificate chain, and
   confirm that its message imprint binds to the code signature; and
7. return an overall `PASS`, `WARNING`, or `FAIL` result.

The downloaded file is **never launched, imported, installed, or passed to a shell as
a command**. Unless `--output` is supplied, it is removed after inspection.

> [!IMPORTANT]
> A valid digital signature establishes file integrity and a link to the signing key.
> It does not prove that the software is safe, appropriate, vulnerability-free, or
> approved for your environment. Treat this as one control within a broader software
> evaluation process.

## How the checks work

The tool deliberately uses two inspection paths:

- **Native Windows path:** `Get-AuthenticodeSignature`, `Get-FileHash`, and
  `.NET X509Chain` provide the Windows trust decision, certificate-chain construction,
  and online revocation checking.
- **Independent structure path:** [Signify](https://signify.readthedocs.io/en/latest/authenticode.html)
  parses embedded PE/MSI Authenticode data, recalculates the special Authenticode
  digest, performs strict signature verification, and validates RFC 3161 data.

The Authenticode digest is different from the ordinary SHA-256 of the complete file.
For a PE image, fields such as the checksum and certificate table are excluded from
the signed image calculation. The calculated value must match the digest stored in
the signed `SpcIndirectDataContent` structure.

## Requirements

- Windows 10, Windows 11, or a supported Windows Server release
- Python 3.11 or newer
- Windows PowerShell 5.1 or PowerShell 7
- Network access to the download host and, by default, certificate revocation services

The current release inspects embedded signatures in PE files such as `.exe`, `.dll`,
and `.sys`, plus MSI installers. Archives, MSIX/AppX packages, scripts, and
catalog-only signatures are outside the current embedded-digest scope and will not
receive a pass.

## Install

```powershell
git clone https://github.com/leongxudong/windows-software-authenticity-validator.git
cd windows-software-authenticity-validator
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
py -m pip install -e .
```

## Usage

Basic inspection:

```powershell
software-authenticity-validator "https://vendor.example/downloads/setup.exe"
```

Compare against a SHA-256 value published through a trusted vendor channel:

```powershell
software-authenticity-validator `
  "https://vendor.example/downloads/setup.exe" `
  --expected-sha256 "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
```

Keep the downloaded file and write a JSON report:

```powershell
software-authenticity-validator `
  "https://vendor.example/downloads/setup.msi" `
  --output ".\downloads\setup.msi" `
  --json | Set-Content -Encoding utf8 ".\reports\setup.json"
```

Use `py -m windows_software_authenticity_validator` instead of the console command if
preferred.

Inspect an existing local installer without running it:

```powershell
software-authenticity-validator --file ".\downloads\setup.exe" --json
```

The local file is copied to a private temporary directory and never modified.

### Options

```text
--file PATH             Inspect a local file instead of a URL
--expected-sha256 HASH  Compare with a vendor-published SHA-256 value
--output PATH           Keep the file at PATH; existing files are never overwritten
--max-mib N             Maximum accepted download size (default: 2048 MiB)
--timeout SECONDS       Timeout for download and PowerShell inspection
--offline               Disable explicit Windows chain revocation checks and force at least WARNING
--allow-http            Permit unencrypted HTTP; HTTPS is required by default
--powershell PATH       Select a PowerShell executable
--json                  Return structured JSON
```

## Result policy

| Check | PASS | WARNING | FAIL |
|---|---|---|---|
| Download | HTTPS download completed without execution | — | Download or safety control failed |
| SHA-256 | Python and PowerShell agree; expected value also agrees when supplied | — | Any supplied or independently calculated value differs |
| Embedded digest | Every calculated Authenticode digest matches | — | Missing, unsupported, unparseable, or mismatched |
| Signature | Windows and strict embedded-signature verification pass | — | Either verification path fails |
| Certificate chain | Windows builds a trusted chain | — | Chain construction, trust, or revocation fails |
| Certificate dates | Signer certificate is valid at the verified timestamp or current verification time | — | Certificate is outside that period |
| RFC 3161 timestamp | Token signature, TSA chain, and message imprint pass | Missing or legacy timestamp | Invalid RFC 3161 token |
| Revocation | Online chain/revocation validation passes | Check deliberately disabled with `--offline` | Online validation fails |

The overall result is the most severe check result. Exit codes are:

| Exit code | Result |
|---:|---|
| `0` | PASS |
| `1` | WARNING |
| `2` | FAIL |

Example text output:

```text
Overall: PASS
URL: https://vendor.example/downloads/setup.exe
File: setup.exe (12345678 bytes)
SHA-256: 0123456789ABCDEF...

[PASS] download: File downloaded as inert bytes; it was not executed.
[PASS] sha256: Python and PowerShell independently calculated the same SHA-256.
[PASS] embedded_authenticode_digest: Every calculated Authenticode image digest matches its embedded digest.
[PASS] authenticode_signature: Native Windows trust and strict embedded-signature verification passed.
```

## Security design and limitations

- `--offline` disables only the explicit Windows X509Chain revocation mode; Windows signature inspection and chain construction may still use the network (for example, intermediate certificates). It is not an air-gapped execution guarantee.
- A native catalog-only trust decision cannot substitute for verification of an embedded signature. A file with multiple embedded signatures receives at least WARNING because Windows reports one selected signer.
- No independently supplied expected hash means that the result does not establish identity as the specific installer you intended to obtain.
- The Windows online chain check concerns the selected signer at the verification time; a successful chain is not proof of fresh revocation data for every embedded signer or timestamp authority. Offline results always warn.

- HTTPS is required by default, including redirects. HTTP requires an explicit flag and forces at least WARNING.
- Credentials embedded in URLs are rejected.
- Downloads are streamed with a size limit, reject truncated or empty responses, and use unique temporary files. A hard link publishes the completed file without overwriting any existing path (requires a hard-link-capable destination filesystem, such as NTFS).
- Existing output files are never overwritten. Files retained with `--output` are still untrusted, including after a FAIL; Python downloads do not necessarily have Windows Mark of the Web. Never run a sample based solely on this report.
- PowerShell is started without a user profile and receives the download only as a
  literal file path for inspection.
- Online certificate validation depends on the machine's trust store, time, proxy,
  root-certificate updates, and access to CRL/OCSP endpoints.
- A matching SHA-256 has provenance value only when the expected value came from a
  separate, trusted vendor channel.
- This tool does not perform antivirus scanning, sandbox detonation, reputation
  analysis, vulnerability assessment, licensing review, privacy review, or business
  approval.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and safe test practices.

## Development and tests

```powershell
py -m pip install -r requirements-dev.txt
py -m pip install -e .
pytest
```

Unit tests cover policy, malformed PowerShell responses, safe streaming and race-safe file publication. The Windows integration test reads system-binary metadata without running the binary.

### Live Windows verification

```powershell
py scripts/validate_windows_lab.py
```

CI retrieves a Microsoft Sysinternals sample from the official HTTPS endpoint, validates its embedded signature, SHA-256, RFC 3161 token and certificate chain in offline chain mode, changes one byte in a temporary copy, and rejects it. It also rejects an inert unsigned fixture. The expected signed result is **WARNING** because the lab explicitly does not require online revocation. JSON reports and SHA-256 evidence are uploaded to the workflow run; no executable samples are retained in artifacts. The sample may change upstream, so record the actual observed hash. The lab separately records an online revocation verdict. If revocation infrastructure is unavailable, the report must say FAIL rather than claim success. A successful lab does not imply online revocation succeeded; inspect its evidence. The lab demonstrates PE validation, not MSI.

## Observed verification

[Verified Windows run, 20 December 2026 (SGT)](https://github.com/leongxudong/windows-software-authenticity-validator/actions/runs/50569671130): all five jobs passed, including 47 tests on each Windows Python version and a real Microsoft-signed PE. Verified the signed image digest, native and independent signature verification, valid RFC 3161 timestamp, offline chain, and rejection of tampered/unsigned inputs. Signed fixture SHA-256: `f3d671b4bab4714746d0034104363d4f6deef591e979e8e37170803e8960487d`. Offline chain mode intentionally returned WARNING.

## Technical references

- Microsoft, [Get-AuthenticodeSignature](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-authenticodesignature)
- Microsoft, [Get-FileHash](https://learn.microsoft.com/powershell/module/microsoft.powershell.utility/get-filehash)
- Microsoft, [X509Chain.Build](https://learn.microsoft.com/dotnet/api/system.security.cryptography.x509certificates.x509chain.build)
- Microsoft, [Windows Authenticode Portable Executable Signature Format](https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/authenticode_pe.docx)
- IETF, [RFC 3161: Time-Stamp Protocol](https://datatracker.ietf.org/doc/html/rfc3161)
- Signify, [Authenticode documentation](https://signify.readthedocs.io/en/latest/authenticode.html)

## License

[MIT](LICENSE)
