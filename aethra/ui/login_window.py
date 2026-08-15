"""Sign-in window.

Deliberately narrow in what it reveals. A failed sign-in shows the same message
whether the username was wrong or the password was, because a login form that
distinguishes the two is an account-enumeration oracle. The only exception is
lockout, where the operator genuinely needs to know why waiting will help.
"""
from __future__ import annotations

import logging
import threading
from typing import Callable, Optional

import customtkinter as ctk

from ..core.constants import APP_NAME, APP_TAGLINE, APP_VERSION
from ..core.exceptions import AccountDisabled, AccountLocked, AuthError
from ..services.platform import Platform
from .theme import Theme, get_theme, icon

log = logging.getLogger(__name__)


class LoginWindow(ctk.CTkToplevel):
    """Modal sign-in dialog. Calls ``on_success`` with the auth context."""

    def __init__(self, master, platform: Platform,
                 on_success: Callable, *, theme: Optional[Theme] = None):
        super().__init__(master)
        self.platform = platform
        self.on_success = on_success
        self.theme = theme or get_theme()
        palette = self.theme.p

        self.title(f"{APP_NAME} — Sign in")
        self.geometry("880x560")
        self.resizable(False, False)
        self.configure(fg_color=palette.bg)
        self.protocol("WM_DELETE_WINDOW", self._cancel)

        self._busy = False
        self._build()
        self._centre()

        self.after(120, self._focus_username)
        self.transient(master)
        self.grab_set()

    # ------------------------------------------------------------- layout --
    def _build(self) -> None:
        palette = self.theme.p
        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="both", expand=True)

        self._build_brand(container)
        self._build_form(container)

    def _build_brand(self, master) -> None:
        """The left panel: identity, and an honest statement of purpose."""
        palette = self.theme.p
        panel = ctk.CTkFrame(master, fg_color=palette.surface, corner_radius=0,
                             width=420)
        panel.pack(side="left", fill="both")
        panel.pack_propagate(False)

        inner = ctk.CTkFrame(panel, fg_color="transparent")
        inner.pack(expand=True, fill="both", padx=42, pady=48)

        ctk.CTkLabel(inner, text=icon("shield"),
                     font=(self.theme.type.family, 46),
                     text_color=palette.accent).pack(anchor="w")
        ctk.CTkLabel(inner, text=APP_NAME,
                     font=(self.theme.type.family,
                           self.theme.type.size(30), "bold"),
                     text_color=palette.text).pack(anchor="w", pady=(10, 0))
        ctk.CTkLabel(inner, text=APP_TAGLINE, font=self.theme.type.small(),
                     text_color=palette.text_muted, wraplength=320,
                     justify="left", anchor="w").pack(anchor="w", pady=(6, 26))

        for glyph, title, detail in (
            ("scan", "Vulnerability assessment", "Nmap host, port and service discovery"),
            ("traffic", "Live traffic analysis", "PyShark capture with flow tracking"),
            ("ids", "Intrusion detection", "Snort signatures plus behavioural detectors"),
            ("threats", "Threat correlation", "One picture from all three subsystems"),
            ("mitigation", "Mitigation guidance", "What to do, in priority order"),
        ):
            row = ctk.CTkFrame(inner, fg_color="transparent")
            row.pack(fill="x", pady=5)
            ctk.CTkLabel(row, text=icon(glyph),
                         font=(self.theme.type.family, 14),
                         text_color=palette.accent, width=26).pack(side="left")
            text = ctk.CTkFrame(row, fg_color="transparent")
            text.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(text, text=title, font=self.theme.type.small(),
                         text_color=palette.text, anchor="w").pack(anchor="w")
            ctk.CTkLabel(text, text=detail, font=self.theme.type.tiny(),
                         text_color=palette.text_faint, anchor="w").pack(
                anchor="w")

        ctk.CTkLabel(inner, text=f"Version {APP_VERSION}",
                     font=self.theme.type.tiny(),
                     text_color=palette.text_faint).pack(anchor="w",
                                                         side="bottom")

    def _build_form(self, master) -> None:
        palette = self.theme.p
        panel = ctk.CTkFrame(master, fg_color="transparent")
        panel.pack(side="left", fill="both", expand=True)

        form = ctk.CTkFrame(panel, fg_color="transparent")
        form.place(relx=0.5, rely=0.5, anchor="center")

        ctk.CTkLabel(form, text="Sign in", font=self.theme.type.h1(),
                     text_color=palette.text).pack(anchor="w")
        ctk.CTkLabel(form, text="Use your laboratory account credentials.",
                     font=self.theme.type.small(),
                     text_color=palette.text_muted).pack(anchor="w",
                                                         pady=(2, 22))

        self.username = self._field(form, "Username", "operator name")
        self.password = self._field(form, "Password", "password", secret=True)
        self.password.bind("<Return>", lambda _e: self.submit())

        options = ctk.CTkFrame(form, fg_color="transparent")
        options.pack(fill="x", pady=(4, 0))
        self.show_password = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            options, text="Show password", variable=self.show_password,
            command=self._toggle_password, font=self.theme.type.tiny(),
            text_color=palette.text_muted, checkbox_width=15,
            checkbox_height=15, corner_radius=3,
            fg_color=palette.accent, hover_color=palette.accent_hover,
            border_color=palette.border_strong).pack(side="left")

        self.status = ctk.CTkLabel(form, text="", font=self.theme.type.small(),
                                   text_color=palette.critical, anchor="w",
                                   wraplength=330, justify="left")
        self.status.pack(fill="x", pady=(12, 0))

        self.submit_button = ctk.CTkButton(
            form, text="Sign in", command=self.submit, height=40, width=336,
            font=self.theme.type.body_bold(), fg_color=palette.accent,
            hover_color=palette.accent_hover, text_color=palette.text_inverse,
            corner_radius=self.theme.radius.md)
        self.submit_button.pack(pady=(14, 0))

        ctk.CTkButton(
            form, text="Exit", command=self._cancel, height=32, width=336,
            font=self.theme.type.small(), fg_color="transparent",
            hover_color=palette.surface_hover, text_color=palette.text_faint,
            corner_radius=self.theme.radius.md).pack(pady=(8, 0))

        # Neither call raises: a sign-in screen that cannot render because a
        # tool is missing locks the operator out of the very settings and
        # diagnostics screens that would tell them so.
        lines = []
        simulated = self.platform.simulated_subsystems()
        if simulated:
            lines.append("Simulation mode active for: " + ", ".join(simulated)
                         + ".\nThe workflow is complete, but this data is "
                           "generated by AETHRA-SEC and does not describe a "
                           "real network.")
        unavailable = self.platform.unavailable_subsystems()
        if unavailable:
            lines.append("Unavailable: " + "; ".join(
                f"{row['subsystem']} -- {row['reason']}" for row in unavailable)
                + ".\nSimulation is switched off, so these subsystems will "
                  "report nothing until the tool is installed.")
        if lines:
            note = ctk.CTkFrame(form, fg_color=palette.surface,
                                corner_radius=self.theme.radius.md)
            note.pack(fill="x", pady=(20, 0))
            ctk.CTkLabel(
                note, text="\n\n".join(lines),
                font=self.theme.type.tiny(), text_color=palette.text_muted,
                wraplength=310, justify="left").pack(padx=12, pady=10)

    def _field(self, master, label: str, placeholder: str,
               secret: bool = False) -> ctk.CTkEntry:
        palette = self.theme.p
        ctk.CTkLabel(master, text=label.upper(), font=self.theme.type.tiny(),
                     text_color=palette.text_faint, anchor="w").pack(
            anchor="w", pady=(10, 3))
        entry = ctk.CTkEntry(
            master, placeholder_text=placeholder, width=336, height=38,
            font=self.theme.type.body(), fg_color=palette.surface,
            border_color=palette.border, text_color=palette.text,
            corner_radius=self.theme.radius.md,
            show="•" if secret else "")
        entry.pack()
        return entry

    def _centre(self) -> None:
        self.update_idletasks()
        width, height = 880, 560
        x = (self.winfo_screenwidth() - width) // 2
        y = (self.winfo_screenheight() - height) // 2
        self.geometry(f"{width}x{height}+{max(0, x)}+{max(0, y)}")

    def _focus_username(self) -> None:
        try:
            self.username.focus_set()
        except Exception:
            pass

    def _toggle_password(self) -> None:
        self.password.configure(show="" if self.show_password.get() else "•")

    # ------------------------------------------------------------ actions --
    def submit(self) -> None:
        if self._busy:
            return
        username = self.username.get().strip()
        password = self.password.get()

        if not username or not password:
            self._show_error("Enter both a username and a password.")
            return

        self._set_busy(True)
        self.status.configure(text="Verifying credentials...",
                              text_color=self.theme.p.text_muted)

        # Hashing is intentionally slow. Doing it on the Tk thread would freeze
        # the window for the duration, so authentication runs on a worker and
        # the result is marshalled back with `after`.
        threading.Thread(target=self._authenticate, args=(username, password),
                         name="aethra-login", daemon=True).start()

    def _authenticate(self, username: str, password: str) -> None:
        # The message is read out here, not inside the callback. Python unbinds
        # the name in `except ... as exc` when the block ends, and the callback
        # does not run until Tk gets round to it -- referring to `exc` from in
        # there raised NameError inside the Tk callback, so the error was never
        # displayed and the button stayed on "Signing in..." for good.
        try:
            context = self.platform.auth.login(username, password)
        except (AccountLocked, AccountDisabled, AuthError) as exc:
            message = exc.user_message()
            self.after(0, lambda: self._show_error(message))
        except Exception as exc:
            log.exception("Unexpected sign-in failure")
            message = f"Sign-in failed unexpectedly: {exc}"
            self.after(0, lambda: self._show_error(message))
        else:
            self.after(0, lambda: self._succeed(context))

    def _succeed(self, context) -> None:
        self._set_busy(False)
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()
        self.on_success(context)

    def _show_error(self, message: str) -> None:
        self._set_busy(False)
        self.status.configure(text=message, text_color=self.theme.p.critical)
        self.password.delete(0, "end")
        self.password.focus_set()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.submit_button.configure(
            state="disabled" if busy else "normal",
            text="Signing in..." if busy else "Sign in")

    def _cancel(self) -> None:
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()
        self.master.destroy()
