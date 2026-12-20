"""Where bundled files (samples, configs) live, whether running from source or as a packaged exe."""
from __future__ import annotations

import sys
from pathlib import Path


def base() -> Path:
    """Repo root from source; the unpacked bundle when frozen by PyInstaller."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parents[1]


def output_dir() -> Path:
    """Default place for results: next to the exe when packaged, out/ in the repo otherwise."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent / "veilsight-output"
    return base() / "out"


ALLOWLIST = base() / "configs" / "allowlist.yaml"
