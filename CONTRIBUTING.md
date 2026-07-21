# Contributing

Contributions that improve validation accuracy, error reporting, test coverage, or
support for additional signed Windows package formats are welcome.

1. Create a focused branch.
2. Install `requirements-dev.txt` and the project in editable mode.
3. Add or update tests for every behavior change.
4. Run `pytest` on Windows before opening a pull request.
5. Explain any trust-policy or result-severity change in the pull request.

Do not commit malware, proprietary installers, private certificates, secrets, or large
binary fixtures. Prefer generated structures, inert byte strings, and mocks. If a real
signed sample is essential, link to a stable official source and document its SHA-256.
