from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from windows_software_authenticity_validator.powershell import inspect_with_powershell


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only integration test")
def test_native_inspection_of_signed_windows_binary() -> None:
    target = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    result = inspect_with_powershell(target, offline=True)
    assert len(result.sha256) == 64
    assert result.signature_status == "Valid"
    assert result.signer_certificate is not None
