"""Entry point for the standalone AI-Based Cybersecurity Threat Detector application."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from threat_detector.paths import resolve_data_dir
from threat_detector.ui import ThreatDetectorWindow


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="AI-Based Cybersecurity Threat Detector")
    parser.add_argument("--data-dir", type=str, default=None, help="Optional custom directory for database, models, and sample datasets")
    parser.add_argument("--no-live", action="store_true", help="Disable automatic live monitoring on launch")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    data_dir = resolve_data_dir(args.data_dir)
    app = QApplication(sys.argv if argv is None else ["ThreatDetector", *argv])
    window = ThreatDetectorWindow(data_dir=data_dir, start_live=not args.no_live)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
