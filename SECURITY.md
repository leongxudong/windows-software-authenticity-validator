# Security policy

## Reporting a vulnerability

Please report a suspected vulnerability privately through GitHub's **Security** tab
using a private vulnerability report. Do not open a public issue containing an exploit,
a malicious sample, credentials, or sensitive download URL.

Include the affected version, operating system, Python and PowerShell versions, a
minimal reproduction, expected result, and observed result. Use hashes or a benign
reproduction in place of sharing malware.

## Safe use

- Run the validator with a standard user account.
- Use a dedicated analysis VM for unknown or high-risk files.
- Do not open, install, import, or execute a downloaded file merely because it passes.
- Verify an expected SHA-256 through a separate trusted channel.
- Do not use `--allow-http` unless there is a documented exception and a separately
  authenticated expected hash.
- Keep Windows trusted roots and revocation information current.

Passing this tool is not an allow-list decision by itself.
