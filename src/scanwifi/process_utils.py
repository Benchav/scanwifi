"""Helpers for running external tools without opening console windows on Windows."""

from __future__ import annotations

import os
import subprocess

# Windows process creation flag: run a console application without creating a console window.
_CREATE_NO_WINDOW = 0x08000000


def hidden_process_creationflags() -> int:
    """Return CREATE_NO_WINDOW on Windows, 0 on other platforms."""
    if os.name == "nt":
        return int(getattr(subprocess, "CREATE_NO_WINDOW", _CREATE_NO_WINDOW))
    return 0
