"""Users, roles, permissions and login sessions."""
from __future__ import annotations

import datetime as dt
from typing import Any, Dict, List, Optional

from ...core.constants import Permission, Role, ROLE_PERMISSIONS
from ...core.exceptions import DuplicateRecord
from ...models.security import Session, User
from .base import BaseRepository

USER_SELECT = """
    SELECT u.*, r.name AS role_name
    FROM {users} u
    LEFT JOIN {roles} r ON r.id = u.role_id
"""


class UserRepository(BaseRepository):
    table = "users"
    model = User
    order_by = "username ASC"

    def _select(self) -> str:
        return USER_SELECT.format(users=self.q("users"), roles=self.q("roles"))

    # -------------------------------------------------------------- reads --
    def find(self, record_id: int) -> Optional[User]:
        row = self.db.query_one(self._select() + " WHERE u.id = %s", (record_id,))
        return User.from_row(row)

    def by_username(self, username: str) -> Optional[User]:
        row = self.db.query_one(
            self._select() + " WHERE LOWER(u.username) = LOWER(%s)", (username.strip(),))
        return User.from_row(row)

    def by_email(self, email: str) -> Optional[User]:
        row = self.db.query_one(
            self._select() + " WHERE LOWER(u.email) = LOWER(%s)", (email.strip(),))
        return User.from_row(row)

    def list_users(self, *, active_only: bool = False, search: str = "",
                   limit: int = 200) -> List[User]:
        sql = self._select()
        params: List[Any] = []
        clauses = []
        if active_only:
            clauses.append("u.is_active = 1")
        if search:
            clauses.append("(u.username LIKE %s OR u.full_name LIKE %s OR u.email LIKE %s)")
            like = f"%{search.strip()}%"
            params += [like, like, like]
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY u.username ASC LIMIT %s"
        params.append(int(limit))
        return User.from_rows(self.db.query(sql, tuple(params)))

    def count_by_role(self) -> Dict[str, int]:
        rows = self.db.query(
            f"SELECT r.name AS role, COUNT(u.id) AS total FROM {self.q('roles')} r "
            f"LEFT JOIN {self.q('users')} u ON u.role_id = r.id GROUP BY r.name")
        return {r["role"]: int(r["total"] or 0) for r in rows}

    # ------------------------------------------------------------- writes --
    def create(self, *, username: str, password_hash: str, role: Role | str = Role.USER,
               email: str = "", full_name: str = "", created_by: Optional[int] = None,
               must_change_password: bool = False) -> User:
        username = username.strip()
        if self.by_username(username):
            raise DuplicateRecord(f"Username '{username}' is already taken")
        role_id = self.role_id(role)
        now = self._now()
        new_id = self.insert_row({
            "username": username,
            "email": email.strip(),
            "full_name": full_name.strip(),
            "password_hash": password_hash,
            "role_id": role_id,
            "is_active": 1,
            "must_change_password": 1 if must_change_password else 0,
            "password_changed_at": now,
            "created_at": now,
            "updated_at": now,
            "created_by": created_by,
        })
        return self.find(new_id)

    def update_profile(self, user_id: int, **fields) -> int:
        allowed = {"email", "full_name", "theme"}
        data = {k: v for k, v in fields.items() if k in allowed}
        if not data:
            return 0
        data["updated_at"] = self._now()
        return self.update_row(user_id, data)

    def set_password(self, user_id: int, password_hash: str,
                     must_change: bool = False) -> int:
        return self.update_row(user_id, {
            "password_hash": password_hash,
            "password_changed_at": self._now(),
            "must_change_password": 1 if must_change else 0,
            "failed_attempts": 0,
            "locked_until": None,
            "updated_at": self._now(),
        })

    def set_role(self, user_id: int, role: Role | str) -> int:
        return self.update_row(user_id, {
            "role_id": self.role_id(role), "updated_at": self._now()})

    def set_active(self, user_id: int, active: bool) -> int:
        return self.update_row(user_id, {
            "is_active": 1 if active else 0, "updated_at": self._now()})

    def record_login(self, user_id: int, ip_address: str = "") -> int:
        return self.update_row(user_id, {
            "last_login_at": self._now(),
            "last_login_ip": ip_address,
            "failed_attempts": 0,
            "locked_until": None,
        })

    def register_failure(self, user_id: int, max_attempts: int,
                         lockout_minutes: int) -> int:
        """Increment the failure counter and lock the account when it trips."""
        row = self.db.query_one(
            f"SELECT failed_attempts FROM {self.t} WHERE id = %s", (user_id,))
        attempts = int((row or {}).get("failed_attempts") or 0) + 1
        data: Dict[str, Any] = {"failed_attempts": attempts}
        if attempts >= max_attempts:
            data["locked_until"] = self._now() + dt.timedelta(minutes=lockout_minutes)
        self.update_row(user_id, data)
        return attempts

    def unlock(self, user_id: int) -> int:
        return self.update_row(user_id, {"failed_attempts": 0, "locked_until": None})

    def delete_user(self, user_id: int) -> int:
        """Deactivate rather than delete so audit history stays intact."""
        return self.set_active(user_id, False)

    def hard_delete(self, user_id: int) -> int:
        return self.delete(user_id)

    # -------------------------------------------------------------- roles --
    def role_id(self, role: Role | str) -> int:
        name = str(role.value if isinstance(role, Role) else role).upper()
        row = self.db.query_one(
            f"SELECT id FROM {self.q('roles')} WHERE UPPER(name) = %s", (name,))
        if row:
            return int(row["id"])
        return self.db.insert(
            f"INSERT INTO {self.q('roles')} (name, description, is_system) VALUES (%s, %s, %s)",
            (name, f"{name} role", 1))

    def ensure_roles(self) -> Dict[str, int]:
        """Create the built-in roles and permission grants if missing."""
        ids: Dict[str, int] = {}
        descriptions = {
            Role.ADMIN: "Full platform control: users, settings, data lifecycle",
            Role.USER: "Operate scans, monitoring and reporting",
        }
        for role in Role:
            role_id = self.role_id(role)
            self.db.execute(
                f"UPDATE {self.q('roles')} SET description = %s WHERE id = %s",
                (descriptions[role], role_id))
            ids[str(role)] = role_id

        for permission in Permission:
            category = permission.value.split(".")[0]
            existing = self.db.query_one(
                f"SELECT id FROM {self.q('permissions')} WHERE code = %s",
                (permission.value,))
            if not existing:
                self.db.insert(
                    f"INSERT INTO {self.q('permissions')} (code, description, category) "
                    "VALUES (%s, %s, %s)",
                    (permission.value, permission.name.replace("_", " ").title(), category))

        for role, permissions in ROLE_PERMISSIONS.items():
            role_id = ids[str(role)]
            for permission in permissions:
                perm_row = self.db.query_one(
                    f"SELECT id FROM {self.q('permissions')} WHERE code = %s",
                    (permission.value,))
                if not perm_row:
                    continue
                pair = self.db.query_one(
                    f"SELECT id FROM {self.q('role_permissions')} "
                    "WHERE role_id = %s AND permission_id = %s",
                    (role_id, perm_row["id"]))
                if not pair:
                    self.db.insert(
                        f"INSERT INTO {self.q('role_permissions')} (role_id, permission_id) "
                        "VALUES (%s, %s)", (role_id, perm_row["id"]))
        return ids

    def permissions_for(self, user_id: int) -> List[str]:
        rows = self.db.query(
            f"SELECT p.code FROM {self.q('permissions')} p "
            f"JOIN {self.q('role_permissions')} rp ON rp.permission_id = p.id "
            f"JOIN {self.q('users')} u ON u.role_id = rp.role_id "
            "WHERE u.id = %s", (user_id,))
        return [r["code"] for r in rows]


class SessionRepository(BaseRepository):
    table = "user_sessions"
    model = Session
    order_by = "started_at DESC"

    def open(self, user_id: int, token: str, *, ip_address: str = "",
             hostname: str = "", timeout_minutes: int = 60) -> Session:
        now = self._now()
        new_id = self.insert_row({
            "user_id": user_id,
            "token": token,
            "ip_address": ip_address,
            "hostname": hostname,
            "started_at": now,
            "last_seen_at": now,
            "expires_at": now + dt.timedelta(minutes=timeout_minutes),
            "is_active": 1,
        })
        return self.find(new_id)

    def by_token(self, token: str) -> Optional[Session]:
        row = self.db.query_one(
            f"SELECT * FROM {self.t} WHERE token = %s AND is_active = 1", (token,))
        return Session.from_row(row)

    def touch(self, token: str, timeout_minutes: int = 60) -> int:
        now = self._now()
        return self.db.execute(
            f"UPDATE {self.t} SET last_seen_at = %s, expires_at = %s "
            "WHERE token = %s AND is_active = 1",
            (now, now + dt.timedelta(minutes=timeout_minutes), token))

    def close(self, token: str, reason: str = "LOGOUT") -> int:
        return self.db.execute(
            f"UPDATE {self.t} SET is_active = 0, ended_at = %s, end_reason = %s "
            "WHERE token = %s", (self._now(), reason, token))

    def close_all_for_user(self, user_id: int, reason: str = "ADMIN") -> int:
        return self.db.execute(
            f"UPDATE {self.t} SET is_active = 0, ended_at = %s, end_reason = %s "
            "WHERE user_id = %s AND is_active = 1", (self._now(), reason, user_id))

    def expire_stale(self) -> int:
        return self.db.execute(
            f"UPDATE {self.t} SET is_active = 0, ended_at = %s, end_reason = 'EXPIRED' "
            "WHERE is_active = 1 AND expires_at < %s", (self._now(), self._now()))

    def active_sessions(self, limit: int = 100) -> List[Session]:
        rows = self.db.query(
            f"SELECT * FROM {self.t} WHERE is_active = 1 "
            "ORDER BY started_at DESC LIMIT %s", (int(limit),))
        return Session.from_rows(rows)
