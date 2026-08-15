"""UI logic that can be exercised without a display.

CustomTkinter needs a real Tk, which a headless test machine does not have, so
the toolkit is stubbed and the methods under test are called against a stand-in
object. That keeps these tests on the real functions rather than on a
reimplementation of them.
"""
from __future__ import annotations

import sys
import types

import pytest

from aethra.core.exceptions import AccountLocked


class _Widget:
    def __init__(self, *a, **kw):
        pass

    def __getattr__(self, name):
        return lambda *a, **kw: None


def _stub_module(monkeypatch, name, attributes):
    module = types.ModuleType(name)
    for attribute in attributes:
        setattr(module, attribute, type(attribute, (_Widget,), {}))
    monkeypatch.setitem(sys.modules, name, module)
    return module


@pytest.fixture
def stub_toolkit(monkeypatch):
    """Stand in for Tk so the UI modules import on a headless machine."""
    _stub_module(monkeypatch, "tkinter",
                 ("Tk", "Toplevel", "Frame", "Label", "Canvas", "Variable",
                  "StringVar", "IntVar", "DoubleVar", "BooleanVar", "Menu",
                  "Event", "PhotoImage", "END", "ttk"))
    _stub_module(monkeypatch, "tkinter.ttk",
                 ("Treeview", "Style", "Scrollbar", "Frame"))
    _stub_module(monkeypatch, "tkinter.font", ("Font", "nametofont"))
    _stub_module(monkeypatch, "tkinter.filedialog",
                 ("askopenfilename", "asksaveasfilename"))
    _stub_module(monkeypatch, "tkinter.messagebox",
                 ("showerror", "showinfo", "askyesno"))
    ctk = _stub_module(monkeypatch, "customtkinter", (
        "CTk", "CTkToplevel", "CTkFrame", "CTkLabel", "CTkButton", "CTkEntry",
        "CTkCheckBox", "CTkTextbox", "CTkScrollableFrame", "CTkComboBox",
        "CTkOptionMenu", "CTkSlider", "CTkSwitch", "CTkProgressBar",
        "CTkTabview", "CTkSegmentedButton", "CTkCanvas", "CTkFont", "CTkImage",
        "CTkScrollbar", "CTkRadioButton", "CTkToolTip"))
    for name in ("set_appearance_mode", "set_default_color_theme",
                 "set_widget_scaling"):
        setattr(ctk, name, lambda *a, **kw: None)

    # Drop anything already imported against the real toolkit, and again on the
    # way out so a stubbed module never leaks into another test.
    for name in [n for n in list(sys.modules) if n.startswith("aethra.ui")]:
        monkeypatch.delitem(sys.modules, name, raising=False)
    yield
    for name in [n for n in list(sys.modules) if n.startswith("aethra.ui")]:
        sys.modules.pop(name, None)


@pytest.fixture
def login_window_cls(stub_toolkit):
    from aethra.ui.login_window import LoginWindow

    return LoginWindow


class _StubWindow:
    """Records what the real _authenticate asks the Tk thread to do."""

    def __init__(self, platform):
        self.platform = platform
        self.deferred = []
        self.errors = []
        self.succeeded = []
        self.busy = True

    def after(self, _delay, callback):
        self.deferred.append(callback)

    def run_pending(self):
        """Run the queued callbacks the way Tk's event loop would -- later."""
        for callback in list(self.deferred):
            callback()

    def _show_error(self, message):
        self.busy = False
        self.errors.append(message)

    def _succeed(self, context):
        self.busy = False
        self.succeeded.append(context)


class TestFailedSignInIsReported:
    """A rejected sign-in has to say so and release the button.

    The failure was marshalled back to the Tk thread as ``lambda:
    self._show_error(exc.user_message())``. Python unbinds the name in
    ``except ... as exc`` at the end of the block, so by the time Tk ran the
    callback the lambda raised NameError instead. The error never appeared, the
    button stayed on "Signing in..." and no further attempt was possible --
    the operator had to kill the window.
    """

    def test_wrong_password_produces_a_message(self, login_window_cls, platform):
        window = _StubWindow(platform)
        login_window_cls._authenticate(window, "admin", "definitely-wrong")
        window.run_pending()
        assert window.errors, "the rejection was never reported"
        assert not window.succeeded

    def test_wrong_password_releases_the_button(self, login_window_cls, platform):
        window = _StubWindow(platform)
        login_window_cls._authenticate(window, "admin", "definitely-wrong")
        window.run_pending()
        assert window.busy is False

    def test_the_message_does_not_say_which_field_was_wrong(
            self, login_window_cls, platform):
        """The form must not become an account-enumeration oracle.

        Only the message itself is compared. A known account also gets a
        "N attempt(s) remaining" hint appended, which an unknown one cannot
        get -- so the full text does still differ. That is a deliberate
        usability trade-off in the auth service, not something this window
        decides, so it is asserted where it is guaranteed.
        """
        unknown = _StubWindow(platform)
        login_window_cls._authenticate(unknown, "no-such-person", "whatever")
        unknown.run_pending()

        wrong = _StubWindow(platform)
        login_window_cls._authenticate(wrong, "admin", "whatever")
        wrong.run_pending()

        assert unknown.errors[0].splitlines()[0] == wrong.errors[0].splitlines()[0]

    def test_a_locked_account_says_so(self, login_window_cls, platform, monkeypatch):
        def locked(*_a, **_kw):
            raise AccountLocked("The account is locked",
                                hint="Try again in 15 minutes.")

        monkeypatch.setattr(platform.auth, "login", locked)
        window = _StubWindow(platform)
        login_window_cls._authenticate(window, "analyst", "whatever")
        window.run_pending()
        assert "locked" in window.errors[0].lower()
        assert window.busy is False

    def test_an_unexpected_failure_still_releases_the_button(
            self, login_window_cls, platform, monkeypatch):
        def boom(*_a, **_kw):
            raise RuntimeError("database went away")

        monkeypatch.setattr(platform.auth, "login", boom)
        window = _StubWindow(platform)
        login_window_cls._authenticate(window, "admin", "Admin@123")
        window.run_pending()
        assert "database went away" in window.errors[0]
        assert window.busy is False

    def test_correct_credentials_still_sign_in(self, login_window_cls, platform):
        window = _StubWindow(platform)
        login_window_cls._authenticate(window, "admin", "Admin@123")
        window.run_pending()
        assert window.succeeded and not window.errors
        assert window.succeeded[0].username == "admin"

    def test_a_retry_after_a_failure_succeeds(self, login_window_cls, platform):
        """The whole point: a typo must not lock you out of the form."""
        first = _StubWindow(platform)
        login_window_cls._authenticate(first, "admin", "wrong-the-first-time")
        first.run_pending()
        assert first.errors and first.busy is False

        second = _StubWindow(platform)
        login_window_cls._authenticate(second, "admin", "Admin@123")
        second.run_pending()
        assert second.succeeded


class TestDeferredCallbacksKeepTheirException:
    """The same idiom is used for every background view action."""

    def test_run_async_reports_the_failure(self, stub_toolkit, monkeypatch):
        from aethra.ui.views import base

        deferred, reported = [], []

        class Stub:
            def after(self, _delay, callback):
                deferred.append(callback)

            def _async_error(self, exc):
                reported.append(exc)

        def explode():
            raise ValueError("the operation failed")

        # Run the worker inline so the callback can be inspected.
        monkeypatch.setattr(
            base.threading, "Thread",
            lambda target, **kw: types.SimpleNamespace(start=target))
        base.BaseView.run_async(Stub(), explode)

        assert deferred, "no callback was scheduled for the failure"
        deferred[0]()               # must not raise NameError
        assert isinstance(reported[0], ValueError)
        assert str(reported[0]) == "the operation failed"
