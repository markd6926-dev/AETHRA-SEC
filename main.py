#!/usr/bin/env python
"""AETHRA-SEC launcher.

A Unified System for Automated Penetration Testing with Real-Time Network
Traffic Analysis and Immediate Threat Mitigation Recommendation.

    python main.py                  start the console
    python main.py --check          verify the environment, no GUI
    python main.py --version        print the version

Set the database up first:

    python -m aethra.database.bootstrap --seed
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Allow running from a checkout without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent))


def _preflight(*, needs_gui: bool = True) -> int:
    """Fail with a readable message rather than a traceback.

    ``needs_gui`` is False for the non-graphical modes: a lab administrator
    running ``--check`` on a headless machine wants the diagnostic report, not
    a complaint that Tkinter is missing.
    """
    if sys.version_info < (3, 9):
        print("AETHRA-SEC requires Python 3.9 or newer. "
              f"You are running {sys.version.split()[0]}.", file=sys.stderr)
        return 1

    if not needs_gui:
        return 0

    try:
        import tkinter  # noqa: F401
    except ImportError:
        print(
            "Tkinter is not available in this Python installation.\n\n"
            "  Windows/macOS: reinstall Python from python.org with the "
            "'tcl/tk and IDLE' option enabled.\n"
            "  Debian/Ubuntu: sudo apt install python3-tk\n"
            "  Fedora/RHEL:   sudo dnf install python3-tkinter\n",
            file=sys.stderr)
        return 1

    try:
        import customtkinter  # noqa: F401
    except ImportError:
        print("CustomTkinter is not installed.\n\n"
              "  pip install -r requirements.txt\n", file=sys.stderr)
        return 1

    return 0


def main() -> int:
    argv = sys.argv[1:]

    # The diagnostic modes must work without a GUI toolkit present: they exist
    # for exactly the machine where something is missing, and a lab admin over
    # SSH needs the report, not a complaint about Tkinter.
    headless = {"--check", "--capture-test"}
    if not ({"--version", "--help", "-h"} & set(argv)):
        code = _preflight(needs_gui=not (headless & set(argv)))
        if code:
            return code

    from aethra.ui.app import main as run_app

    return run_app(argv)


if __name__ == "__main__":
    raise SystemExit(main())
