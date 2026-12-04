"""Portable path helpers that work from source and PyInstaller bundles."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def app_root() -> Path:
    """Return the directory containing the executable or project root."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def bundle_dir() -> Path:
    """Return the directory containing bundled read-only assets."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return app_root()


def resolve_data_dir(custom_dir: str | Path | None = None) -> Path:
    """Resolve a writable data directory, preferring portable app_data beside the app."""
    candidates: list[Path] = []
    if custom_dir:
        candidates.append(Path(custom_dir))
    env_dir = os.environ.get("THREAT_DETECTOR_DATA_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    # Portable mode: store data right next to the app when the folder is writable.
    candidates.append(app_root() / "app_data")
    # Fallback for read-only install locations (e.g. Program Files or /opt).
    candidates.append(Path.home() / ".ai_threat_detector")

    for candidate in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            probe = candidate / ".write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return candidate
        except OSError:
            continue
    raise RuntimeError("No writable data directory could be created.")
