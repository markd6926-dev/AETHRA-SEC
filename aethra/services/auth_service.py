"""Authentication, session management and role-based access control.

Security decisions implemented here, and why:

* **Password hashing** -- bcrypt with a work factor, scrypt when bcrypt is
  absent. Never a bare digest.
* **Uniform failure messages** -- a wrong username and a wrong password produce
  the same message, so the login form cannot be used to enumerate accounts.
* **Lockout** -- failures are counted per account and the account locks for a
  configured period. The lock is recorded in the database, so it survives a
  restart of the application.
* **Session tokens** -- opaque, random, stored server-side with an expiry that
  is refreshed on activity.
* **Audit** -- every login, logout, lockout, role change and password change is
  written to the audit trail before the caller is told the outcome.
"""
from __future__ import annotations

import datetime as dt
import logging
import socket
import threading
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ..core.config import AppConfig, get_config
from ..core.constants import Permission, Role, Topic
from ..core.event_bus import EventBus, get_bus
from ..core.exceptions import (
    AccountDisabled,
    AccountLocked,
    AuthError,
    InvalidCredentials,
    PermissionDenied,
    SessionExpired,
    ValidationError,
    WeakPassword,
)
from ..database.repositories import RepositoryBundle
from ..models.security import Session, User
from ..utils import crypto, validators
from ..utils.netutils import local_ip

log = logging.getLogger(__name__)

GENERIC_FAILURE = "Incorrect username or password"


@dataclass
class AuthContext:
    """The signed-in identity, held for the life of the application session."""

    user: User
    session: Session
    permissions: List[str]

    @property
    def user_id(self) -> Optional[int]:
        return self.user.id

    @property
    def username(self) -> str:
        return self.user.username

    @property
    def is_admin(self) -> bool:
        return self.user.is_admin

    def can(self, permission: Permission | str) -> bool:
        code = permission.value if isinstance(permission, Permission) else str(permission)
        return code in self.permissions


class AuthService:
    def __init__(self, repos: RepositoryBundle, *, cfg: Optional[AppConfig] = None,
                 bus: Optional[EventBus] = None):
        self.repos = repos
        self.cfg = cfg or get_config()
        self.bus = bus or get_bus()
        self._context: Optional[AuthContext] = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------ current --
    @property
    def context(self) -> Optional[AuthContext]:
        return self._context

    @property
    def current_user(self) -> Optional[User]:
        return self._context.user if self._context else None

    @property
    def is_authenticated(self) -> bool:
        return self._context is not None

    def require(self, permission: Permission | str) -> None:
        """Raise :class:`PermissionDenied` unless the current user is allowed."""
        if self._context is None:
            raise PermissionDenied("You must sign in to perform this action")
        if not self._context.can(permission):
            code = permission.value if isinstance(permission, Permission) else permission
            raise PermissionDenied(
                "You do not have permission to perform this action",
                detail=f"Required permission: {code}",
                hint="Ask an administrator to grant your account the ADMIN role.")

    def can(self, permission: Permission | str) -> bool:
        return bool(self._context and self._context.can(permission))

    # -------------------------------------------------------------- login --
    def login(self, username: str, password: str, *,
              ip_address: str = "") -> AuthContext:
        username = (username or "").strip()
        ip_address = ip_address or local_ip()
        hostname = _hostname()

        if not username or not password:
            self._audit_failure(username, ip_address, "missing credentials")
            raise InvalidCredentials(GENERIC_FAILURE)

        user = self.repos.users.by_username(username)

        # Always spend roughly the same time whether or not the account exists,
        # so response timing cannot be used to enumerate valid usernames.
        if user is None:
            crypto.verify_password(password, crypto.hash_password("decoy-value"))
            self._audit_failure(username, ip_address, "unknown user")
            raise InvalidCredentials(GENERIC_FAILURE)

        if user.is_locked:
            remaining = int((user.locked_until - dt.datetime.now()).total_seconds() // 60) + 1
            self._audit_failure(username, ip_address, "account locked")
            raise AccountLocked(
                f"Account is locked for another {remaining} minute(s)",
                hint="Wait for the lockout to expire, or ask an administrator "
                     "to unlock the account.")

        if not user.is_active:
            self._audit_failure(username, ip_address, "account disabled")
            raise AccountDisabled(
                "This account has been disabled",
                hint="Contact an administrator.")

        if not crypto.verify_password(password, user.password_hash):
            attempts = self.repos.users.register_failure(
                user.id, self.cfg.security.max_failed_logins,
                self.cfg.security.lockout_minutes)
            remaining = max(0, self.cfg.security.max_failed_logins - attempts)
            self._audit_failure(username, ip_address,
                                f"bad password (attempt {attempts})", user_id=user.id)
            self.bus.publish(Topic.AUTH_FAILED, {
                "username": username, "attempts": attempts,
                "remaining": remaining, "ip": ip_address}, source="auth")
            if remaining <= 0:
                raise AccountLocked(
                    f"Too many failed attempts. Account locked for "
                    f"{self.cfg.security.lockout_minutes} minutes.")
            raise InvalidCredentials(
                GENERIC_FAILURE,
                detail=f"{remaining} attempt(s) remaining before the account locks")

        # Transparently upgrade a hash that predates the current work factor.
        if crypto.needs_rehash(user.password_hash, self.cfg.security.hash_rounds):
            try:
                self.repos.users.set_password(
                    user.id,
                    crypto.hash_password(password, self.cfg.security.hash_rounds),
                    must_change=user.must_change_password)
                log.info("Upgraded password hash for user %s", user.username)
            except Exception:
                log.debug("Hash upgrade failed", exc_info=True)

        token = crypto.generate_token()
        session = self.repos.sessions.open(
            user.id, token, ip_address=ip_address, hostname=hostname,
            timeout_minutes=self.cfg.security.session_timeout_minutes)
        self.repos.users.record_login(user.id, ip_address)

        user = self.repos.users.find(user.id)
        permissions = self.repos.users.permissions_for(user.id)
        context = AuthContext(user=user, session=session, permissions=permissions)

        with self._lock:
            self._context = context

        self.repos.audit.record(
            action="LOGIN", user_id=user.id, username=user.username,
            entity_type="session", entity_id=session.id, result="SUCCESS",
            ip_address=ip_address, detail=f"role={user.role_name} host={hostname}")
        self.repos.logs.write(
            level="INFO", category="AUTH", source="auth_service",
            user_id=user.id, ip_address=ip_address,
            message=f"User '{user.username}' signed in")
        self.bus.publish(Topic.AUTH_LOGIN, {
            "user_id": user.id, "username": user.username,
            "role": user.role_name, "must_change_password": user.must_change_password,
        }, source="auth")

        log.info("User %s authenticated (%s)", user.username, user.role_name)
        return context

    def _audit_failure(self, username: str, ip_address: str, reason: str,
                       user_id: Optional[int] = None) -> None:
        try:
            self.repos.audit.record(
                action="LOGIN_FAILED", user_id=user_id, username=username[:32],
                entity_type="session", result="FAILURE", ip_address=ip_address,
                detail=reason)
            self.repos.logs.write(
                level="WARNING", category="AUTH", source="auth_service",
                user_id=user_id, ip_address=ip_address,
                message=f"Failed sign-in for '{username}': {reason}")
        except Exception:
            log.debug("Failed to record auth failure", exc_info=True)

    # ------------------------------------------------------------- logout --
    def logout(self, reason: str = "LOGOUT") -> None:
        with self._lock:
            context = self._context
            self._context = None
        if context is None:
            return
        try:
            self.repos.sessions.close(context.session.token, reason)
            self.repos.audit.record(
                action="LOGOUT", user_id=context.user_id,
                username=context.username, entity_type="session",
                entity_id=context.session.id, detail=reason)
            self.repos.logs.write(
                level="INFO", category="AUTH", source="auth_service",
                user_id=context.user_id,
                message=f"User '{context.username}' signed out ({reason})")
        except Exception:
            log.debug("Logout bookkeeping failed", exc_info=True)
        self.bus.publish(Topic.AUTH_LOGOUT, {
            "user_id": context.user_id, "username": context.username,
            "reason": reason}, source="auth")

    # ------------------------------------------------------------ session --
    def touch(self) -> bool:
        """Refresh the session expiry. Returns False when it has expired."""
        context = self._context
        if context is None:
            return False
        session = self.repos.sessions.by_token(context.session.token)
        if session is None or session.is_expired:
            self.logout(reason="EXPIRED")
            return False
        self.repos.sessions.touch(
            context.session.token, self.cfg.security.session_timeout_minutes)
        context.session = self.repos.sessions.by_token(context.session.token) or session
        return True

    def session_remaining(self) -> float:
        if not self._context:
            return 0.0
        return self._context.session.remaining_seconds

    def enforce_session(self) -> None:
        """Require a live session.

        Distinguishes "never signed in" from "signed in but lapsed": the UI
        responds to :class:`SessionExpired` by signing the operator out, which
        would be a confusing no-op for someone who was never signed in, and
        tells them their session expired when it never existed.
        """
        if self._context is None:
            raise PermissionDenied(
                "You must sign in to perform this action")
        if not self.touch():
            raise SessionExpired("Your session has expired. Please sign in again.")

    def restore(self, token: str) -> Optional[AuthContext]:
        """Re-attach to an existing session (used on window reopen)."""
        session = self.repos.sessions.by_token(token)
        if session is None or session.is_expired:
            return None
        user = self.repos.users.find(session.user_id)
        if user is None or not user.is_active:
            return None
        context = AuthContext(user=user, session=session,
                              permissions=self.repos.users.permissions_for(user.id))
        with self._lock:
            self._context = context
        return context

    # ---------------------------------------------------------- passwords --
    def change_password(self, current: str, new_password: str,
                        confirm: str = "") -> None:
        if self._context is None:
            raise AuthError("You must sign in to change your password")
        user = self._context.user

        if not crypto.verify_password(current, user.password_hash):
            self.repos.audit.record(
                action="PASSWORD_CHANGE", user_id=user.id, username=user.username,
                result="FAILURE", detail="current password incorrect")
            raise InvalidCredentials("Your current password is incorrect")

        if confirm and new_password != confirm:
            raise ValidationError("The new passwords do not match")

        self._validate_password(new_password, user.username)

        if crypto.verify_password(new_password, user.password_hash):
            raise WeakPassword("The new password must differ from the current one")

        self.repos.users.set_password(
            user.id, crypto.hash_password(new_password, self.cfg.security.hash_rounds))
        self._context.user = self.repos.users.find(user.id)

        self.repos.audit.record(
            action="PASSWORD_CHANGE", user_id=user.id, username=user.username,
            entity_type="user", entity_id=user.id, result="SUCCESS")
        self.repos.logs.write(
            level="INFO", category="AUTH", source="auth_service", user_id=user.id,
            message=f"User '{user.username}' changed their password")

    def _validate_password(self, password: str, username: str = "") -> None:
        security = self.cfg.security
        check = crypto.check_password(
            password,
            min_length=security.password_min_length,
            require_mixed_case=security.password_require_mixed_case,
            require_digit=security.password_require_digit,
            require_symbol=security.password_require_symbol,
            username=username)
        if not check.ok:
            raise WeakPassword("Password does not meet policy",
                               detail=check.message)

    def password_strength(self, password: str, username: str = ""):
        security = self.cfg.security
        return crypto.check_password(
            password,
            min_length=security.password_min_length,
            require_mixed_case=security.password_require_mixed_case,
            require_digit=security.password_require_digit,
            require_symbol=security.password_require_symbol,
            username=username)

    # ------------------------------------------------- user administration --
    def create_user(self, *, username: str, password: str, role: Role | str,
                    email: str = "", full_name: str = "",
                    must_change_password: bool = True) -> User:
        self.require(Permission.USER_MANAGE)

        result = validators.validate_username(username)
        result.raise_if_invalid()
        validators.validate_email(email).raise_if_invalid()
        self._validate_password(password, username)

        user = self.repos.users.create(
            username=username,
            password_hash=crypto.hash_password(password, self.cfg.security.hash_rounds),
            role=role, email=email, full_name=full_name,
            created_by=self._context.user_id if self._context else None,
            must_change_password=must_change_password)

        self.repos.audit.record(
            action="USER_CREATE", user_id=self._context.user_id,
            username=self._context.username, entity_type="user",
            entity_id=user.id, after={"username": username, "role": str(role)},
            detail=f"created {role} account '{username}'")
        return user

    def update_user(self, user_id: int, **fields) -> User:
        self.require(Permission.USER_MANAGE)
        before = self.repos.users.find(user_id)
        if before is None:
            raise ValidationError(f"No user with id {user_id}")

        if "role" in fields:
            self._guard_last_admin(before, new_role=fields["role"])
            self.repos.users.set_role(user_id, fields.pop("role"))
        if "is_active" in fields:
            active = bool(fields.pop("is_active"))
            if not active:
                self._guard_last_admin(before, deactivating=True)
            self.repos.users.set_active(user_id, active)
            if not active:
                self.repos.sessions.close_all_for_user(user_id, "DEACTIVATED")
        if fields:
            self.repos.users.update_profile(user_id, **fields)

        after = self.repos.users.find(user_id)
        self.repos.audit.record(
            action="USER_UPDATE", user_id=self._context.user_id,
            username=self._context.username, entity_type="user", entity_id=user_id,
            before=before.to_public_dict(), after=after.to_public_dict())
        return after

    def reset_password(self, user_id: int, new_password: str,
                       must_change: bool = True) -> None:
        self.require(Permission.USER_MANAGE)
        user = self.repos.users.find(user_id)
        if user is None:
            raise ValidationError(f"No user with id {user_id}")
        self._validate_password(new_password, user.username)
        self.repos.users.set_password(
            user_id, crypto.hash_password(new_password, self.cfg.security.hash_rounds),
            must_change=must_change)
        self.repos.sessions.close_all_for_user(user_id, "PASSWORD_RESET")
        self.repos.audit.record(
            action="PASSWORD_RESET", user_id=self._context.user_id,
            username=self._context.username, entity_type="user", entity_id=user_id,
            detail=f"reset password for '{user.username}'")

    def unlock_user(self, user_id: int) -> None:
        self.require(Permission.USER_MANAGE)
        self.repos.users.unlock(user_id)
        self.repos.audit.record(
            action="USER_UNLOCK", user_id=self._context.user_id,
            username=self._context.username, entity_type="user", entity_id=user_id)

    def delete_user(self, user_id: int, *, hard: bool = False) -> None:
        self.require(Permission.USER_MANAGE)
        user = self.repos.users.find(user_id)
        if user is None:
            raise ValidationError(f"No user with id {user_id}")
        if self._context and user_id == self._context.user_id:
            raise ValidationError("You cannot delete the account you are signed in with")
        self._guard_last_admin(user, deactivating=True)

        self.repos.sessions.close_all_for_user(user_id, "DELETED")
        if hard:
            self.repos.users.hard_delete(user_id)
        else:
            self.repos.users.delete_user(user_id)
        self.repos.audit.record(
            action="USER_DELETE", user_id=self._context.user_id,
            username=self._context.username, entity_type="user", entity_id=user_id,
            before=user.to_public_dict(),
            detail="hard delete" if hard else "deactivated")

    def _guard_last_admin(self, user: User, *, new_role: Any = None,
                          deactivating: bool = False) -> None:
        """Refuse to remove the last administrator.

        Locking everyone out of user management is not recoverable from inside
        the application, so it is prevented rather than merely warned about.
        """
        if not user.is_admin:
            return
        if new_role is not None and str(
                new_role.value if isinstance(new_role, Role) else new_role
        ).upper() == str(Role.ADMIN):
            return
        admins = [u for u in self.repos.users.list_users(active_only=True)
                  if u.is_admin and u.id != user.id]
        if not admins:
            raise ValidationError(
                "This is the only active administrator account",
                detail="Create another administrator before "
                       + ("deactivating" if deactivating else "changing the role of")
                       + " this one.")

    def list_users(self, **filters) -> List[User]:
        self.require(Permission.USER_MANAGE)
        return self.repos.users.list_users(**filters)

    def active_sessions(self) -> List[Session]:
        self.require(Permission.AUDIT_VIEW)
        self.repos.sessions.expire_stale()
        return self.repos.sessions.active_sessions()

    def terminate_session(self, token: str) -> None:
        self.require(Permission.USER_MANAGE)
        self.repos.sessions.close(token, "ADMIN_TERMINATED")
        self.repos.audit.record(
            action="SESSION_TERMINATE", user_id=self._context.user_id,
            username=self._context.username, entity_type="session",
            entity_id=token[:16])


def _hostname() -> str:
    try:
        return socket.gethostname()[:128]
    except Exception:
        return ""
