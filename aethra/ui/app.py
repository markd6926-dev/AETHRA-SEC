"""Application entry point: build the platform, sign in, run the console."""
from __future__ import annotations

import logging
import sys
import traceback
from typing import Optional

from ..core.config import AppConfig, get_config
from ..core.constants import APP_NAME, APP_VERSION
from ..core.exceptions import AethraError, ConnectionFailed
from ..core.logging_setup import setup_logging
from ..services.platform import Platform
from .theme import init_theme

log = logging.getLogger(__name__)


class AethraApp:
    """Owns the whole desktop application lifecycle."""

    def __init__(self, cfg: Optional[AppConfig] = None):
        self.cfg = cfg or get_config()
        setup_logging(self.cfg)
        self.theme = init_theme(self.cfg)
        self.platform: Optional[Platform] = None
        self.window = None

    # ------------------------------------------------------------------ run --
    def run(self) -> int:
        try:
            self.platform = Platform.create(self.cfg)
        except ConnectionFailed as exc:
            self._fatal("Database connection failed", exc.user_message())
            return 2
        except Exception as exc:
            log.exception("Platform failed to start")
            self._fatal("AETHRA-SEC could not start", str(exc))
            return 2

        # Sign in, run the console, and come back here if the operator signed
        # out rather than quit -- switching accounts should not mean relaunching
        # the application from the file manager. The platform outlives each
        # session; only the console window and the user's own services do not.
        while True:
            if not self._sign_in():
                break                      # the sign-in screen was cancelled

            self._launch_console()
            if self.window is None:
                break
            try:
                self.window.mainloop()
            except KeyboardInterrupt:
                self.window.on_close()

            signed_out = getattr(self.window, "sign_out_requested", False)
            self.window = None
            if not signed_out:
                break                      # the console was closed for good

        self._shutdown()
        return 0

    def _sign_in(self) -> bool:
        """Show the sign-in screen. True once authenticated, False if cancelled."""
        import customtkinter as ctk

        from .login_window import LoginWindow

        # A hidden root owns the Tk main loop while the login dialog runs; the
        # console window replaces it once authentication succeeds.
        root = ctk.CTk()
        root.withdraw()
        root.title(APP_NAME)
        authenticated = False

        def on_success(_context) -> None:
            nonlocal authenticated
            authenticated = True
            try:
                root.destroy()
            except Exception:
                pass

        LoginWindow(root, self.platform, on_success, theme=self.theme)
        try:
            root.mainloop()
        except KeyboardInterrupt:
            pass
        try:
            root.destroy()                 # a cancelled dialog leaves it alive
        except Exception:
            pass
        return authenticated

    def _launch_console(self) -> None:
        from .main_window import MainWindow

        auto_capture = bool(
            self.platform.repos.settings.get("capture.auto_start", False))
        context = self.platform.auth.context

        self.platform.start_background_services(
            capture=auto_capture,
            user_id=context.user_id if context else None)

        self.window = MainWindow(self.platform, theme=self.theme)

    def _shutdown(self) -> None:
        if self.platform is not None:
            try:
                self.platform.shutdown()
            except Exception:
                log.exception("Shutdown failed")

    # ---------------------------------------------------------------- errors --
    def _fatal(self, title: str, message: str) -> None:
        """Report a start-up failure through the GUI if possible, else stderr."""
        log.critical("%s: %s", title, message)
        try:
            import tkinter as tk
            from tkinter import messagebox

            root = tk.Tk()
            root.withdraw()
            messagebox.showerror(f"{APP_NAME} — {title}", message)
            root.destroy()
        except Exception:
            print(f"\n{title}\n{'-' * len(title)}\n{message}\n", file=sys.stderr)


def main(argv: Optional[list] = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]

    if "--version" in argv:
        print(f"{APP_NAME} {APP_VERSION}")
        return 0
    if "--help" in argv or "-h" in argv:
        print(f"""{APP_NAME} {APP_VERSION}

Usage: python main.py [options]

  --version         print the version and exit
  --help            show this message
  --config PATH     use an alternative settings file
  --check           verify the environment and exit without opening the UI
  --capture-test [IFACE]
                    run tshark directly on an interface and report what it
                    does. Use when live traffic shows no packets.

Set up the database first:
  python -m aethra.database.bootstrap --seed
""")
        return 0

    config_path = None
    if "--config" in argv:
        index = argv.index("--config")
        if index + 1 < len(argv):
            config_path = argv[index + 1]

    cfg = AppConfig.load(config_path) if config_path else get_config()

    if "--check" in argv:
        return _environment_check(cfg)

    if "--capture-test" in argv:
        index = argv.index("--capture-test")
        wanted = ""
        if index + 1 < len(argv) and not argv[index + 1].startswith("-"):
            wanted = argv[index + 1]
        return _capture_test(cfg, wanted)

    return AethraApp(cfg).run()


def _capture_test(cfg: AppConfig, interface: str = "") -> int:
    """Ask tshark directly whether it can capture here.

    A capture that yields nothing looks the same whether the fault is ours,
    PyShark's, Npcap's or the wireless driver's. This takes every one of our
    layers out of the path so the answer is attributable.
    """
    from ..engines.packet.pyshark_adapter import capture_selftest

    print(f"{APP_NAME} {APP_VERSION} — capture self-test\n")
    print("  Running tshark directly for a few seconds. Generate some network")
    print("  traffic now (load a web page) so there is something to capture.\n")

    report = capture_selftest(interface, cfg.integrations.tshark_path)

    print(f"  tshark path      : {report['tshark'] or 'not found'}")
    if report["version"]:
        print(f"  tshark version   : {report['version']}")
    if report["interfaces"]:
        print(f"  interfaces       : {', '.join(report['interfaces'][:10])}")
    if report["interface"]:
        print(f"  chosen interface : {report['interface']}")
    if report["device"] and report["device"] != report["interface"]:
        print(f"  capture device   : {report['device']}")
    if report["returncode"] is not None:
        print(f"  tshark exit code : {report['returncode']}")
        print(f"  packets captured : {report['packets']}")
    if report["stderr"]:
        print("\n  tshark said:")
        for line in report["stderr"].splitlines():
            print(f"    {line}")

    ok = report["verdict"] == "capture works"
    print(f"\n  {'[ ok ]' if ok else '[WARN]'} {report['verdict']}")
    if report["hint"]:
        print(f"         {report['hint']}")
    return 0 if ok else 1


def _environment_check(cfg: AppConfig) -> int:
    """Non-graphical readiness check, for lab setup scripts."""
    setup_logging(cfg)
    print(f"{APP_NAME} {APP_VERSION} — environment check\n")

    try:
        platform = Platform.create(cfg, ensure_seed=False)
    except Exception as exc:
        print(f"  FAIL  platform: {exc}")
        return 2

    failures = 0
    for row in platform.health.diagnostics():
        marker = " ok " if row["ok"] else "WARN"
        if not row["ok"]:
            failures += 1
        print(f"  [{marker}] {row['check']:<32} {row['detail']}")
        if not row["ok"] and row.get("hint"):
            print(f"          -> {row['hint']}")

    simulated = platform.simulated_subsystems()
    if simulated:
        print(f"\n  Simulation mode active for: {', '.join(simulated)}")
        print("  The platform is fully usable; results are generated, not observed.")

    platform.shutdown()
    print(f"\n  {failures} check(s) need attention."
          if failures else "\n  All checks passed.")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
