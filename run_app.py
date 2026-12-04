"""Cross-platform launcher for AI-Based Cybersecurity Threat Detector."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parent
    # Prefer local .venv inside ThreatDetectorApp, then parent workspace .venv, then current python
    candidates = [
        root / ".venv" / "Scripts" / "python.exe",
        root / ".venv" / "bin" / "python",
        root.parent / ".venv" / "Scripts" / "python.exe",
        root.parent / ".venv" / "bin" / "python",
        Path(sys.executable),
    ]
    python_exe = next((p for p in candidates if p.exists()), Path(sys.executable))
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.call([str(python_exe), str(root / "main.py"), *sys.argv[1:]], cwd=str(root), env=env)


if __name__ == "__main__":
    raise SystemExit(main())
