"""Users, passwords, sign-in limits, sessions and the first-run setup code (docs/auth.md).

Rules, and why:

- Passwords are hashed with argon2id (64 MiB, 3 passes, 1 lane). They have 12 to 256 characters.
- A sign-in that fails gives one generic answer whatever the reason (unknown user, wrong password,
  disabled user, locked user), and an unknown user costs the same hashing work as a known one.
- At most 5 failures a minute per user name and per client address; after that every further
  failure doubles the wait (1, 2, 4 ... 60 seconds). 10 failures in a row lock the user for
  15 minutes. The per-address and per-name counters live in memory (the application runs one
  worker); the lock is stored with the user.
- The cookie value is 32 random bytes; the database keeps only its SHA-256. A session ends after
  8 hours without a request or 7 days after sign-in, on logout, or when its user is disabled.
- The first admin is created through the setup route, which needs a one-time code. Only the
  SHA-256 of the code is stored, the code is deleted when it is used, and once any admin exists
  the setup route does not exist (404).

Nothing here writes a password, a cookie value or a setup code to a log.
"""

import hashlib
import hmac
import math
import re
import secrets
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import sqlalchemy as sa
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Request, Response
from sqlalchemy import Connection
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError

from driftsniff.db.engine import Database
from driftsniff.db.tables import (
    DEFAULT_WORKSPACE_ID,
    USER_ROLES,
    acknowledgements,
    api_tokens,
    audit_events,
    enrichments,
    notes,
    path_mutes,
    sessions,
    settings,
    users,
)

SESSION_COOKIE: Final = "ds_session"
ROLE_RANK: Final = {role: rank for rank, role in enumerate(USER_ROLES, start=1)}

ARGON2_MEMORY_KIB: Final = 64 * 1024
ARGON2_TIME_COST: Final = 3
ARGON2_PARALLELISM: Final = 1
MIN_PASSWORD_CHARS: Final = 12
MAX_PASSWORD_CHARS: Final = 256
MIN_USERNAME_CHARS: Final = 3
MAX_USERNAME_CHARS: Final = 64

FAILURES_PER_MINUTE: Final = 5
THROTTLE_WINDOW: Final = timedelta(seconds=60)
MAX_DELAY_SECONDS: Final = 60
LOCK_AFTER_FAILURES: Final = 10
LOCK_DURATION: Final = timedelta(minutes=15)
_MAX_THROTTLE_KEYS: Final = 4096
_MAX_NAME_KEY_CHARS: Final = 128

IDLE_TIMEOUT: Final = timedelta(hours=8)
ABSOLUTE_LIFETIME: Final = timedelta(days=7)
LAST_SEEN_REFRESH: Final = timedelta(seconds=60)
_MAX_COOKIE_CHARS: Final = 128
_TOKEN_BYTES: Final = 32

SETUP_CODE_SETTING: Final = "setup_code_hash"
_CODE_ALPHABET: Final = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
_CODE_GROUPS: Final = 4
_CODE_GROUP_CHARS: Final = 4

ACTOR_SYSTEM: Final = "system"
ACTION_SETUP_COMPLETED: Final = "setup.completed"
ACTION_USER_CREATED: Final = "user.created"
ACTION_USER_LOCKED: Final = "user.locked"
ACTION_USER_DISABLED: Final = "user.disabled"
ACTION_USER_ENABLED: Final = "user.enabled"
ACTION_USER_ROLE_CHANGED: Final = "user.role_changed"
ACTION_USER_DELETED: Final = "user.deleted"
# The action TokenService.revoke writes (bearer.ACTION_TOKEN_REVOKED; bearer imports this module).
ACTION_TOKEN_REVOKED: Final = "token.revoked"  # noqa: S105
ACTION_PROFILE_CHANGED: Final = "user.profile_changed"
ACTION_PASSWORD_CHANGED: Final = "user.password_changed"  # noqa: S105 (an audit action name)
# The account page (docs/auth.md, Account): the shown name, the picture and the theme.
THEMES: Final = ("light", "dark", "system")
MAX_DISPLAY_NAME_CHARS: Final = 80
MAX_PICTURE_BYTES: Final = 512 * 1024
# A picture is recognised by its first bytes, never by its name or the type the browser sends:
# PNG, JPEG and WebP only, so nothing else is ever served back.
_PICTURE_SIGNATURES: Final = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
)

_TIME_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
_ACCOUNT_COLUMNS: Final = (
    users.c.id,
    users.c.username,
    users.c.password_hash,
    users.c.role,
    users.c.disabled,
    users.c.locked_until,
)
_SESSION_COLUMNS: Final = (
    sessions.c.id,
    sessions.c.user_id,
    sessions.c.csrf_token,
    sessions.c.last_seen_at,
    sessions.c.expires_at,
    users.c.username,
    users.c.role,
    users.c.disabled,
    users.c.display_name,
    users.c.avatar_type,
    users.c.avatar_version,
    users.c.theme,
)
_USERNAME: Final = re.compile(
    rf"[a-z0-9][a-z0-9._@+-]{{{MIN_USERNAME_CHARS - 1},{MAX_USERNAME_CHARS - 1}}}"
)


class AuthError(Exception):
    """Base class of the errors the sign-in code raises; messages never hold secrets."""


class LoginFailedError(AuthError):
    """The sign-in failed. The reason is deliberately not told."""


class LoginThrottledError(AuthError):
    """Too many failures: try again after ``retry_after`` seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("too many failed attempts")
        self.retry_after = retry_after


class SetupUnavailableError(AuthError):
    """An admin already exists, so the setup code and the setup route are gone."""


class SetupCodeError(AuthError):
    """The setup code is wrong, already used or was never issued."""


class UsernameError(AuthError, ValueError):
    """The user name does not follow the rules, or is already taken."""


class UsernameTakenError(UsernameError):
    """The user name follows the rules but another user already has it."""


class UsernameRetiredError(UsernameError):
    """The user name belonged to a deleted user; the audit log still names that person by it."""


class PasswordPolicyError(AuthError, ValueError):
    """The password is shorter than 12 or longer than 256 characters."""


class LastAdminError(AuthError):
    """The change would leave no enabled admin."""


class UserInUseError(AuthError):
    """The user cannot be deleted: acknowledgements, notes, mutes or token notes name them."""


# The fields of the password form an AccountInputError of change_password names.
FIELD_CURRENT_PASSWORD: Final = "current_password"  # noqa: S105 - form field names, not passwords
FIELD_NEW_PASSWORD: Final = "new_password"  # noqa: S105
FIELD_CONFIRM_PASSWORD: Final = "confirm_password"  # noqa: S105


class AccountInputError(AuthError, ValueError):
    """A value of the account page breaks its rule; ``field`` names the form it came from, or for
    the password form the field (``FIELD_CURRENT_PASSWORD``, ``FIELD_NEW_PASSWORD``)."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


@dataclass(frozen=True, slots=True)
class UserSummary:
    """A user as an admin may list them: never the password hash."""

    user_id: int
    username: str
    role: str
    disabled: bool
    locked: bool
    created_at: str


@dataclass(frozen=True, slots=True)
class Principal:
    """The signed-in user a request belongs to."""

    user_id: int
    username: str
    role: str
    session_id: int
    csrf_token: str = field(repr=False)
    # the account page: the shown name (empty shows the user name), the picture's version
    # (0 when there is no picture) and the theme
    display_name: str = ""
    picture_version: int = 0
    theme: str = "system"


@dataclass(frozen=True, slots=True)
class SessionGrant:
    """A new session: the cookie value (shown once, to the browser) and who it belongs to."""

    cookie_value: str = field(repr=False)
    principal: Principal


def make_password_hasher(
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> PasswordHasher:
    """The argon2id hasher; the defaults are the production parameters."""
    return PasswordHasher(time_cost=time_cost, memory_cost=memory_kib, parallelism=parallelism)


def check_password_policy(password: str, username: str = "") -> None:
    """Raise PasswordPolicyError unless the password has 12 to 256 characters and is not the
    user name (in any case).

    The one password rule: the first setup, Settings › Users, the Account page and the
    Development seed all check a password here.
    """
    if len(password) < MIN_PASSWORD_CHARS:
        raise PasswordPolicyError(
            f"the password must have at least {MIN_PASSWORD_CHARS} characters"
        )
    if len(password) > MAX_PASSWORD_CHARS:
        raise PasswordPolicyError(f"the password must have at most {MAX_PASSWORD_CHARS} characters")
    if username and password.lower() == username.lower():
        raise PasswordPolicyError("the password must not be the user name")


def picture_type_of(data: bytes) -> str | None:
    """The media type of a picture by its first bytes, or None when it is no picture we take."""
    for signature, media_type in _PICTURE_SIGNATURES:
        if data.startswith(signature):
            return media_type
    if len(data) > 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def normalise_username(raw: str) -> str:
    """The stored form of a user name (trimmed, lower case); UsernameError for a bad name."""
    name = raw.strip().lower()
    if _USERNAME.fullmatch(name) is None:
        raise UsernameError(
            f"the user name must have {MIN_USERNAME_CHARS} to {MAX_USERNAME_CHARS} characters: "
            "letters, digits and . _ @ + - "
            "(it starts with a letter or a digit)"
        )
    return name


def stamp(moment: datetime) -> str:
    """UTC ISO 8601 text ending in Z, the format of every stored timestamp."""
    return moment.astimezone(UTC).strftime(_TIME_FORMAT)


def parse_stamp(text: str) -> datetime:
    """The inverse of :func:`stamp`."""
    return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=UTC)


def hash_cookie_value(value: str) -> str:
    """The SHA-256 (hex) of a session cookie value: the only form that is stored."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _normalise_code(code: str) -> str:
    return re.sub(r"[\s-]", "", code).upper()


def _hash_code(code: str) -> str:
    return hashlib.sha256(_normalise_code(code).encode("utf-8")).hexdigest()


def new_setup_code() -> str:
    """A fresh code of 16 characters (about 79 bits) in four groups, easy to read aloud."""
    groups = [
        "".join(secrets.choice(_CODE_ALPHABET) for _ in range(_CODE_GROUP_CHARS))
        for _ in range(_CODE_GROUPS)
    ]
    return "-".join(groups)


def request_is_https(request: Request, *, trusted_proxy: bool) -> bool:
    """True when the request reached the application over HTTPS.

    The forwarded scheme counts only when DRIFTSNIFF_TRUSTED_PROXY says the proxy is trusted.
    """
    if request.url.scheme == "https":
        return True
    if trusted_proxy:
        forwarded = request.headers.get("x-forwarded-proto", "")
        return forwarded.split(",")[0].strip().lower() == "https"
    return False


def set_session_cookie(response: Response, value: str, *, secure: bool) -> None:
    """Attach the session cookie: HttpOnly, SameSite Lax, Secure over HTTPS."""
    response.set_cookie(
        SESSION_COOKIE, value, httponly=True, samesite="lax", secure=secure, path="/"
    )


def clear_session_cookie(response: Response, *, secure: bool) -> None:
    """Ask the browser to drop the session cookie."""
    response.delete_cookie(SESSION_COOKIE, httponly=True, samesite="lax", secure=secure, path="/")


@dataclass(slots=True)
class _Failures:
    times: list[datetime] = field(default_factory=list)
    blocked_until: datetime | None = None


class LoginThrottle:
    """Failure counters per key (a user name or a client address), with an exponential wait.

    A key with 5 failures inside the last minute is refused until ``blocked_until``; the wait
    starts at 1 second and doubles with every further failure, up to 60 seconds. A key that has
    been quiet for a minute starts again.
    """

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, _Failures] = OrderedDict()

    def retry_after(self, key: str) -> int:
        """Seconds to wait before the key may try again; 0 when it may."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.blocked_until is None:
                return 0
            remaining = (entry.blocked_until - self._clock()).total_seconds()
            return math.ceil(remaining) if remaining > 0 else 0

    def record_failure(self, key: str) -> None:
        """Count one failure and, from the fifth in a minute on, start or double the wait."""
        now = self._clock()
        with self._lock:
            entry = self._entries.pop(key, None) or _Failures()
            entry.times = [t for t in entry.times if now - t < THROTTLE_WINDOW]
            entry.times.append(now)
            excess = len(entry.times) - FAILURES_PER_MINUTE
            if excess >= 0:
                delay = min(2 ** min(excess, 6), MAX_DELAY_SECONDS)
                entry.blocked_until = now + timedelta(seconds=delay)
            self._entries[key] = entry
            while len(self._entries) > _MAX_THROTTLE_KEYS:
                self._entries.popitem(last=False)

    def clear(self, key: str) -> None:
        """Forget the key (after a successful sign-in)."""
        with self._lock:
            self._entries.pop(key, None)


def _utc_now() -> datetime:
    return datetime.now(UTC)


class AuthService:
    """Everything about who may sign in: users, sessions, throttling and the setup code."""

    def __init__(
        self,
        database: Database,
        *,
        clock: Callable[[], datetime] = _utc_now,
        hasher: PasswordHasher | None = None,
    ) -> None:
        self._db = database
        self._clock = clock
        self._hasher = make_password_hasher() if hasher is None else hasher
        self._throttle = LoginThrottle(clock)
        self._dummy_hash: str | None = None

    # -- passwords -----------------------------------------------------------------------------

    def _dummy(self) -> str:
        """A hash of a random password, checked when the user is unknown, disabled or locked."""
        if self._dummy_hash is None:
            self._dummy_hash = self._hasher.hash(secrets.token_urlsafe(24))
        return self._dummy_hash

    def _verify(self, stored_hash: str, password: str) -> bool:
        try:
            return self._hasher.verify(stored_hash, password)
        except (VerificationError, InvalidHashError):
            return False

    def now(self) -> datetime:
        """The current time of this service (its injected clock)."""
        return self._clock()

    # -- users ---------------------------------------------------------------------------------

    def has_admin(self) -> bool:
        """True when any user has the admin role (a disabled admin still counts)."""
        with self._db.read() as connection:
            return _admin_exists(connection)

    def create_user(
        self, username: str, password: str, role: str, *, actor: str = ACTOR_SYSTEM
    ) -> int:
        """Add a user and return the id; UsernameError, PasswordPolicyError or ValueError.

        ``actor`` is the user name the audit event ``user.created`` is written for.
        """
        if role not in ROLE_RANK:
            raise ValueError(f"the role must be one of: {', '.join(USER_ROLES)}")
        name = normalise_username(username)
        check_password_policy(password, name)
        password_hash = self._hasher.hash(password)
        now = self._clock()
        with self._db.write() as connection:
            user_id = _insert_user(connection, name, password_hash, role, now)
            _audit(connection, now, actor, ACTION_USER_CREATED, name, {"role": role})
        return user_id

    def list_users(self) -> tuple[UserSummary, ...]:
        """Every user, by name, with the role, the disabled flag and whether a lock is running."""
        now = self._clock()
        with self._db.read() as connection:
            rows = connection.execute(
                sa.select(
                    users.c.id,
                    users.c.username,
                    users.c.role,
                    users.c.disabled,
                    users.c.locked_until,
                    users.c.created_at,
                ).order_by(users.c.username)
            ).all()
        return tuple(
            UserSummary(
                user_id=int(row.id),
                username=str(row.username),
                role=str(row.role),
                disabled=bool(row.disabled),
                locked=row.locked_until is not None and now < parse_stamp(row.locked_until),
                created_at=str(row.created_at),
            )
            for row in rows
        )

    def set_user_disabled(
        self, user_id: int, *, disabled: bool, actor: str, keep_one_admin: bool = False
    ) -> bool:
        """Disable or enable a user. Disabling ends every session of the user at once.

        Returns False when no such user exists. With ``keep_one_admin``, disabling the only
        enabled admin raises LastAdminError and changes nothing (checked in the same transaction).
        """
        now = self._clock()
        with self._db.write() as connection:
            row = connection.execute(
                sa.select(users.c.username, users.c.role, users.c.disabled).where(
                    users.c.id == user_id
                )
            ).first()
            if row is None:
                return False
            if keep_one_admin and disabled and row.role == "admin" and not row.disabled:
                _keep_one_enabled_admin(connection, user_id)
            connection.execute(
                sa.update(users).where(users.c.id == user_id).values(disabled=disabled)
            )
            if disabled:
                connection.execute(sa.delete(sessions).where(sessions.c.user_id == user_id))
            action = ACTION_USER_DISABLED if disabled else ACTION_USER_ENABLED
            _audit(connection, now, actor, action, row.username, None)
        return True

    def set_user_role(self, user_id: int, role: str, *, actor: str) -> bool:
        """Give a user another role; the next request of their sessions has the new role.

        Returns False when no such user exists; ValueError for an unknown role. Taking the admin
        role from the only enabled admin raises LastAdminError and changes nothing (checked in the
        same transaction). The same role again changes nothing and writes no audit event.

        Only an admin makes API tokens, so taking the admin role away also revokes every token of
        the user that is still active, in the same transaction, each with its own
        ``token.revoked`` event as a revoke in Settings writes.
        """
        if role not in ROLE_RANK:
            raise ValueError(f"the role must be one of: {', '.join(USER_ROLES)}")
        now = self._clock()
        with self._db.write() as connection:
            row = connection.execute(
                sa.select(users.c.username, users.c.role, users.c.disabled).where(
                    users.c.id == user_id
                )
            ).first()
            if row is None:
                return False
            if row.role == role:
                return True
            if row.role == "admin" and not row.disabled:
                _keep_one_enabled_admin(connection, user_id)
            connection.execute(sa.update(users).where(users.c.id == user_id).values(role=role))
            detail = {"from": str(row.role), "to": role}
            _audit(connection, now, actor, ACTION_USER_ROLE_CHANGED, row.username, detail)
            if row.role == "admin" and role != "admin":
                _revoke_tokens_of(connection, now, actor, user_id)
        return True

    def delete_user(self, user_id: int, *, actor: str) -> bool:
        """Delete a user with their sessions and API tokens; False when no such user exists.

        Each token that is still active is revoked first, with its own ``token.revoked`` event, so
        the audit log says which tokens went with the user.

        The only enabled admin raises LastAdminError. A user whose name stands on recorded work
        (an acknowledgement, a note, a mute, or a note sent with one of their tokens) raises
        UserInUseError: that record keeps its author, so the user is disabled instead. Both are
        checked in the same transaction as the delete.
        """
        now = self._clock()
        with self._db.write() as connection:
            row = connection.execute(
                sa.select(users.c.username, users.c.role, users.c.disabled).where(
                    users.c.id == user_id
                )
            ).first()
            if row is None:
                return False
            if row.role == "admin" and not row.disabled:
                _keep_one_enabled_admin(connection, user_id)
            if _has_recorded_work(connection, user_id):
                raise UserInUseError(
                    "the user has acknowledgements, notes or mutes on record; disable the user"
                    " instead"
                )
            _revoke_tokens_of(connection, now, actor, user_id)
            connection.execute(sa.delete(users).where(users.c.id == user_id))
            _audit(connection, now, actor, ACTION_USER_DELETED, row.username, {"role": row.role})
        return True

    # -- sign-in -------------------------------------------------------------------------------

    def login(self, username: str, password: str, address: str) -> SessionGrant:
        """Check the credentials and start a session.

        Raises LoginThrottledError while the user name or the address must wait, and
        LoginFailedError (always the same message) for every other failure.
        """
        name = username.strip().lower()
        keys = (f"ip:{address}", f"user:{name[:_MAX_NAME_KEY_CHARS]}")
        wait = max(self._throttle.retry_after(key) for key in keys)
        if wait > 0:
            raise LoginThrottledError(wait)
        with self._db.read() as connection:
            query = sa.select(*_ACCOUNT_COLUMNS).where(users.c.username == name)
            row = connection.execute(query).first()
        now = self._clock()
        account = row
        if account is not None and (
            account.disabled
            or (account.locked_until is not None and now < parse_stamp(account.locked_until))
        ):
            account = None
        candidate = password if len(password) <= MAX_PASSWORD_CHARS else ""
        stored_hash = self._dummy() if account is None else account.password_hash
        verified = self._verify(stored_hash, candidate)
        if account is None or not verified:
            self._register_failure(keys, None if account is None else account.id, now)
            raise LoginFailedError("invalid user name or password")
        new_hash = None
        if self._hasher.check_needs_rehash(stored_hash):
            new_hash = self._hasher.hash(password)
        with self._db.write() as connection:
            values: dict[str, Any] = {"failed_logins": 0, "locked_until": None}
            if new_hash is not None:
                values["password_hash"] = new_hash
            connection.execute(sa.update(users).where(users.c.id == account.id).values(**values))
            grant = _start_session(connection, account.id, account.username, account.role, now)
        self._throttle.clear(keys[1])
        return grant

    def _register_failure(self, keys: tuple[str, str], user_id: int | None, now: datetime) -> None:
        for key in keys:
            self._throttle.record_failure(key)
        if user_id is None:
            return
        with self._db.write() as connection:
            connection.execute(
                sa.update(users)
                .where(users.c.id == user_id)
                .values(failed_logins=users.c.failed_logins + 1)
            )
            row = connection.execute(
                sa.select(users.c.username, users.c.failed_logins).where(users.c.id == user_id)
            ).one()
            if row.failed_logins >= LOCK_AFTER_FAILURES:
                connection.execute(
                    sa.update(users)
                    .where(users.c.id == user_id)
                    .values(failed_logins=0, locked_until=stamp(now + LOCK_DURATION))
                )
                _audit(connection, now, ACTOR_SYSTEM, ACTION_USER_LOCKED, row.username, None)

    # -- sessions ------------------------------------------------------------------------------

    def authenticate(self, cookie_value: str | None) -> Principal | None:
        """The user a cookie value belongs to, or None (unknown, expired, idle, user disabled)."""
        if not cookie_value or len(cookie_value) > _MAX_COOKIE_CHARS:
            return None
        token_hash = hash_cookie_value(cookie_value)
        with self._db.read() as connection:
            query = sa.select(*_SESSION_COLUMNS).join(users, users.c.id == sessions.c.user_id)
            row = connection.execute(query.where(sessions.c.token_hash == token_hash)).first()
        if row is None:
            return None
        now = self._clock()
        last_seen = parse_stamp(row.last_seen_at)
        ended = now >= parse_stamp(row.expires_at) or now - last_seen >= IDLE_TIMEOUT
        if row.disabled or ended:
            with self._db.write() as connection:
                connection.execute(sa.delete(sessions).where(sessions.c.id == row.id))
            return None
        if now - last_seen >= LAST_SEEN_REFRESH:
            with self._db.write() as connection:
                connection.execute(
                    sa.update(sessions)
                    .where(sessions.c.id == row.id)
                    .values(last_seen_at=stamp(now))
                )
        return Principal(
            row.user_id,
            row.username,
            row.role,
            row.id,
            row.csrf_token,
            display_name=row.display_name or "",
            picture_version=int(row.avatar_version) if row.avatar_type else 0,
            theme=row.theme if row.theme in THEMES else "system",
        )

    def logout(self, cookie_value: str) -> None:
        """Delete the session of the cookie value (nothing happens when there is none)."""
        with self._db.write() as connection:
            connection.execute(
                sa.delete(sessions).where(sessions.c.token_hash == hash_cookie_value(cookie_value))
            )

    # -- the account of the signed-in user ----------------------------------------------------

    def set_display_name(self, principal: Principal, raw: str) -> None:
        """Save the shown name (spaces folded; empty shows the user name again)."""
        name = " ".join(raw.split())
        if len(name) > MAX_DISPLAY_NAME_CHARS:
            raise AccountInputError(
                "name", f"the name must have at most {MAX_DISPLAY_NAME_CHARS} characters"
            )
        if any(ord(char) < 32 or ord(char) == 127 for char in name):
            raise AccountInputError("name", "the name must not hold control characters")
        self._update_account(principal, {"display_name": name or None}, {"field": "display_name"})

    def set_theme(self, principal: Principal, theme: str) -> None:
        """Save the theme: light, dark or system (the device's own setting)."""
        if theme not in THEMES:
            raise AccountInputError("theme", "the theme must be light, dark or system")
        self._update_account(principal, {"theme": theme}, None)

    def set_picture(self, principal: Principal, data: bytes) -> None:
        """Save a PNG, JPEG or WebP picture of at most 512 KB, recognised by its first bytes."""
        if len(data) > MAX_PICTURE_BYTES:
            raise AccountInputError(
                "picture", f"the picture must be at most {MAX_PICTURE_BYTES // 1024} KB"
            )
        media_type = picture_type_of(data)
        if media_type is None:
            raise AccountInputError("picture", "the picture must be a PNG, JPEG or WebP image")
        values = {
            "avatar": data,
            "avatar_type": media_type,
            "avatar_version": users.c.avatar_version + 1,
        }
        self._update_account(principal, values, {"field": "picture", "bytes": str(len(data))})

    def remove_picture(self, principal: Principal) -> None:
        """Remove the picture; the shell shows the initials again."""
        values = {"avatar": None, "avatar_type": None, "avatar_version": users.c.avatar_version + 1}
        self._update_account(principal, values, {"field": "picture", "removed": "true"})

    def picture(self, user_id: int) -> tuple[bytes, str] | None:
        """The picture of a user and its media type, or None."""
        with self._db.read() as connection:
            row = connection.execute(
                sa.select(users.c.avatar, users.c.avatar_type).where(users.c.id == user_id)
            ).first()
        if row is None or row.avatar is None or row.avatar_type is None:
            return None
        return bytes(row.avatar), str(row.avatar_type)

    def change_password(self, principal: Principal, current: str, new: str) -> None:
        """Change the password after checking the current one; every other session ends.

        A wrong current password raises AccountInputError (field ``current_password``) and counts
        like a failed sign-in for the user name, so the form cannot be used to guess it faster. A
        new password that breaks the password rule or is the current one raises it with the
        field ``new_password``; nothing changes and no session ends then.
        """
        key = f"user:{principal.username[:_MAX_NAME_KEY_CHARS]}"  # the key a sign-in uses
        wait = self._throttle.retry_after(key)
        if wait > 0:
            raise LoginThrottledError(wait)
        with self._db.read() as connection:
            stored = connection.execute(
                sa.select(users.c.password_hash).where(users.c.id == principal.user_id)
            ).scalar_one()
        if len(current) > MAX_PASSWORD_CHARS or not self._verify(stored, current):
            self._throttle.record_failure(key)
            raise AccountInputError(FIELD_CURRENT_PASSWORD, "the current password is wrong")
        try:
            check_password_policy(new, principal.username)
        except PasswordPolicyError as error:
            # "the password must have ..." becomes "the new password must have ...".
            rule = str(error).removeprefix("the ")
            raise AccountInputError(FIELD_NEW_PASSWORD, f"the new {rule}") from error
        if new == current:
            raise AccountInputError(
                FIELD_NEW_PASSWORD, "the new password must not be the current one"
            )
        password_hash = self._hasher.hash(new)
        now = self._clock()
        with self._db.write() as connection:
            connection.execute(
                sa.update(users)
                .where(users.c.id == principal.user_id)
                .values(password_hash=password_hash)
            )
            connection.execute(
                sa.delete(sessions).where(
                    sessions.c.user_id == principal.user_id,
                    sessions.c.id != principal.session_id,
                )
            )
            _audit(
                connection,
                now,
                principal.username,
                ACTION_PASSWORD_CHANGED,
                principal.username,
                None,
            )

    def _update_account(
        self, principal: Principal, values: dict[str, Any], detail: dict[str, str] | None
    ) -> None:
        now = self._clock()
        with self._db.write() as connection:
            connection.execute(
                sa.update(users).where(users.c.id == principal.user_id).values(**values)
            )
            if detail is not None:
                _audit(
                    connection,
                    now,
                    principal.username,
                    ACTION_PROFILE_CHANGED,
                    principal.username,
                    detail,
                )

    # -- first-run setup -----------------------------------------------------------------------

    def issue_setup_code(self) -> str:
        """Make a new one-time setup code and return it, replacing an earlier code.

        Only the hash is stored, so this is the one time the code is visible. Raises
        SetupUnavailableError when an admin exists.
        """
        code = new_setup_code()
        with self._db.write() as connection:
            if _admin_exists(connection):
                raise SetupUnavailableError("an admin already exists")
            _store_code_hash(connection, code)
        return code

    def ensure_setup_code(self) -> str | None:
        """Issue a code when there is no admin and no unused code; None otherwise."""
        code = new_setup_code()
        with self._db.write() as connection:
            if _admin_exists(connection) or _stored_code_hash(connection) is not None:
                return None
            _store_code_hash(connection, code)
        return code

    def complete_setup(self, code: str, username: str, password: str, address: str) -> SessionGrant:
        """Create the first admin with the setup code and sign them in.

        SetupUnavailableError when an admin exists (the route answers 404), LoginThrottledError
        after repeated wrong codes, SetupCodeError for a wrong code, UsernameError or
        PasswordPolicyError for input that breaks the rules (the code stays valid then).
        """
        if self.has_admin():
            raise SetupUnavailableError("an admin already exists")
        throttle_key = f"setup:{address}"
        wait = self._throttle.retry_after(throttle_key)
        if wait > 0:
            raise LoginThrottledError(wait)
        with self._db.read() as connection:
            code_ok = _code_matches(_stored_code_hash(connection), code)
        if not code_ok:
            self._throttle.record_failure(throttle_key)
            raise SetupCodeError("the setup code is not valid")
        name = normalise_username(username)
        check_password_policy(password, name)
        password_hash = self._hasher.hash(password)
        now = self._clock()
        with self._db.write() as connection:
            if _admin_exists(connection):
                raise SetupUnavailableError("an admin already exists")
            # Deleting the row is the single use: a second request finds nothing to delete.
            used = connection.execute(
                sa.delete(settings).where(
                    settings.c.workspace_id == DEFAULT_WORKSPACE_ID,
                    settings.c.key == SETUP_CODE_SETTING,
                    settings.c.value == _hash_code(code),
                )
            )
            if used.rowcount != 1:
                raise SetupCodeError("the setup code is not valid")
            user_id = _insert_user(connection, name, password_hash, "admin", now)
            _audit(connection, now, name, ACTION_SETUP_COMPLETED, name, None)
            grant = _start_session(connection, user_id, name, "admin", now)
        self._throttle.clear(throttle_key)
        return grant


def _keep_one_enabled_admin(connection: Connection, user_id: int) -> None:
    """LastAdminError unless an enabled admin other than ``user_id`` exists."""
    others = connection.execute(
        sa.select(users.c.id)
        .where(users.c.role == "admin", users.c.disabled.is_(False))
        .where(users.c.id != user_id)
        .limit(1)
    ).first()
    if others is None:
        raise LastAdminError("at least one admin must stay enabled")


def _revoke_tokens_of(connection: Connection, now: datetime, actor: str, user_id: int) -> None:
    """Revoke every active API token of the user, one ``token.revoked`` event each."""
    active = connection.execute(
        sa.select(api_tokens.c.id, api_tokens.c.token_prefix)
        .where(api_tokens.c.user_id == user_id, api_tokens.c.revoked_at.is_(None))
        .order_by(api_tokens.c.id)
    ).all()
    for token in active:
        connection.execute(
            sa.update(api_tokens).where(api_tokens.c.id == token.id).values(revoked_at=stamp(now))
        )
        _audit(connection, now, actor, ACTION_TOKEN_REVOKED, token.token_prefix, None)


def _has_recorded_work(connection: Connection, user_id: int) -> bool:
    """Whether an acknowledgement, a note, a mute or a token's note names the user."""
    tokens = sa.select(api_tokens.c.id).where(api_tokens.c.user_id == user_id)
    for query in (
        sa.select(acknowledgements.c.id).where(acknowledgements.c.user_id == user_id),
        sa.select(notes.c.id).where(notes.c.user_id == user_id),
        sa.select(path_mutes.c.id).where(path_mutes.c.user_id == user_id),
        sa.select(enrichments.c.id).where(enrichments.c.token_id.in_(tokens)),
    ):
        if connection.execute(query.limit(1)).first() is not None:
            return True
    return False


def _admin_exists(connection: Connection) -> bool:
    found = connection.execute(sa.select(users.c.id).where(users.c.role == "admin").limit(1))
    return found.first() is not None


def _stored_code_hash(connection: Connection) -> str | None:
    value = connection.execute(
        sa.select(settings.c.value).where(
            settings.c.workspace_id == DEFAULT_WORKSPACE_ID, settings.c.key == SETUP_CODE_SETTING
        )
    ).scalar()
    return None if value is None else str(value)


def _store_code_hash(connection: Connection, code: str) -> None:
    statement = sqlite_insert(settings).values(
        workspace_id=DEFAULT_WORKSPACE_ID, key=SETUP_CODE_SETTING, value=_hash_code(code)
    )
    connection.execute(
        statement.on_conflict_do_update(
            index_elements=["workspace_id", "key"], set_={"value": statement.excluded.value}
        )
    )


def _code_matches(stored_hash: str | None, code: str) -> bool:
    presented = _hash_code(code)
    return stored_hash is not None and hmac.compare_digest(stored_hash, presented)


def _insert_user(
    connection: Connection, username: str, password_hash: str, role: str, now: datetime
) -> int:
    """Insert a user. A name a deleted user had is refused (UsernameRetiredError), so an older
    audit entry or activity line that names it never reads as the new person's."""
    retired = connection.execute(
        sa.select(audit_events.c.id)
        .where(audit_events.c.action == ACTION_USER_DELETED, audit_events.c.target == username)
        .limit(1)
    ).first()
    if retired is not None:
        raise UsernameRetiredError("this name belonged to a deleted user; choose another")
    try:
        result = connection.execute(
            sa.insert(users).values(
                username=username,
                password_hash=password_hash,
                role=role,
                created_at=stamp(now),
            )
        )
    except IntegrityError as error:
        raise UsernameTakenError("that user name is already taken") from error
    return _inserted_id(result)


def _inserted_id(result: Any) -> int:
    """The primary key of the row an insert just made."""
    return int(result.inserted_primary_key[0])


def _start_session(
    connection: Connection, user_id: int, username: str, role: str, now: datetime
) -> SessionGrant:
    """Insert a session row and return its cookie value; ended sessions are cleaned up here."""
    connection.execute(
        sa.delete(sessions).where(
            sa.or_(
                sessions.c.expires_at <= stamp(now),
                sessions.c.last_seen_at <= stamp(now - IDLE_TIMEOUT),
            )
        )
    )
    cookie_value = secrets.token_urlsafe(_TOKEN_BYTES)
    csrf_token = secrets.token_urlsafe(_TOKEN_BYTES)
    result = connection.execute(
        sa.insert(sessions).values(
            user_id=user_id,
            token_hash=hash_cookie_value(cookie_value),
            csrf_token=csrf_token,
            created_at=stamp(now),
            last_seen_at=stamp(now),
            expires_at=stamp(now + ABSOLUTE_LIFETIME),
        )
    )
    session_id = _inserted_id(result)
    return SessionGrant(cookie_value, Principal(user_id, username, role, session_id, csrf_token))


def _audit(
    connection: Connection,
    now: datetime,
    actor: str,
    action: str,
    target: str | None,
    detail: dict[str, str] | None,
) -> None:
    connection.execute(
        sa.insert(audit_events).values(
            at=stamp(now), actor=actor, action=action, target=target, detail=detail
        )
    )
