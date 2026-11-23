"""In-memory lab state shared by every challenge.

Each application instance owns an isolated LabState: seeded users, signing
keys, an in-memory SQLite key store, OAuth codes, refresh tokens, and the JWT
revocation list. Nothing here is production hardened; the lab only needs
deterministic, cheap state so tests can build two isolated instances.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.config import WEAK_HMAC_SECRET
from app.security.policy import now_ts

# Lab-grade cost factor. Production systems should use 300k+ iterations or a
# memory-hard function such as argon2id.
PBKDF2_ITERATIONS = 20_000

# Fixed content of the "publicly readable" note file used by the kid path
# traversal challenge. The attacker learns these bytes over HTTP and abuses
# them as a signing key through the traversal.
PUBLIC_NOTE_CONTENT = (
    "team-collab-notes: shared sticky-note material readable by anyone with "
    "repo access (attacker-known-key-material-2026)"
)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _scheme, iterations, salt_hex, digest_hex = stored.split("$", 3)
        computed = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations)
        )
        return hmac.compare_digest(computed.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


@dataclass
class User:
    username: str
    user_id: str
    role: str
    scopes: list[str]
    email: str
    password_hash: str


@dataclass
class OAuthCodeRecord:
    code: str
    user: str
    client_id: str
    redirect_uri: str
    state: str | None
    used: bool = False


@dataclass
class RefreshTokenRecord:
    token: str
    username: str
    family_id: str
    used: bool = False
    revoked: bool = False


# username, password, role, scopes, email
_SEED_USERS: list[tuple[str, str, str, list[str], str]] = [
    ("alice", "alice-password", "user", ["read"], "alice@example.com"),
    ("bob", "bob-password", "user", ["read", "write"], "bob@example.com"),
    ("admin", "admin-password", "admin", ["read", "write", "admin"], "admin@example.com"),
    ("attacker", "attacker-password", "user", ["read"], "attacker@evil.example"),
]

# Seed hashes are computed once per process. The demo credentials are public
# lab fixtures documented in the README; they are not secrets.
_SEED_HASHES = {username: hash_password(password) for username, password, *_ in _SEED_USERS}


class LabState:
    """Everything mutable the lab endpoints touch, scoped to one app instance."""

    def __init__(self, secure_mode: bool, base_dir: Path) -> None:
        self.secure_mode = secure_mode
        self.base_dir = base_dir
        self.lock = threading.RLock()
        self.users: dict[str, User] = {
            username: User(
                username=username,
                user_id=str(uuid.uuid4()),
                role=role,
                scopes=list(scopes),
                email=email,
                password_hash=_SEED_HASHES[username],
            )
            for username, _password, role, scopes, email in _SEED_USERS
        }
        self.primary_key = secrets.token_bytes(32)
        self.weak_key = WEAK_HMAC_SECRET.encode("utf-8")
        self.revoked_jtis: dict[str, int] = {}
        self.refresh_tokens: dict[str, RefreshTokenRecord] = {}
        self.oauth_codes: dict[str, OAuthCodeRecord] = {}

        # Challenge 3 material: one registered key file plus a publicly
        # readable note file whose contents the attacker can learn via HTTP.
        self.keys_dir = base_dir / "keys"
        self.notes_dir = base_dir / "notes"
        self.keys_dir.mkdir(parents=True, exist_ok=True)
        self.notes_dir.mkdir(parents=True, exist_ok=True)
        # The registered kid maps to a file named exactly like the kid, so
        # the plain (keys_dir / kid) join works for the honest path too.
        self.kid_key_file = self.keys_dir / "lab_key_1"
        self.kid_key_file.write_text(secrets.token_hex(32), encoding="utf-8")
        self.known_kids = {"lab_key_1"}
        self.public_notes_file = self.notes_dir / "public_notes.txt"
        self.public_notes_file.write_text(PUBLIC_NOTE_CONTENT, encoding="utf-8")

        self._init_key_db()

    def _init_key_db(self) -> None:
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db_lock = threading.Lock()
        with self._db_lock, self._db:
            self._db.execute("CREATE TABLE jwt_keys (kid TEXT PRIMARY KEY, secret TEXT NOT NULL)")
            self._db.executemany(
                "INSERT INTO jwt_keys (kid, secret) VALUES (?, ?)",
                [(f"lab-key-2026-{suffix}", secrets.token_hex(32)) for suffix in ("a", "b")],
            )

    def key_secret_safe(self, kid: str) -> str | None:
        """Parameterized key lookup used by the secure kid SQLi branch."""
        with self._db_lock:
            row = self._db.execute("SELECT secret FROM jwt_keys WHERE kid = ?", (kid,)).fetchone()
        return row[0] if row else None

    def key_secret_unsafe(self, kid: str) -> str | None:
        """Deliberately injectable lookup used by the vulnerable kid SQLi branch."""
        query = f"SELECT secret FROM jwt_keys WHERE kid = '{kid}'"
        with self._db_lock:
            try:
                row = self._db.execute(query).fetchone()
            except sqlite3.Error:
                return None
        return row[0] if row else None

    def kid_key_bytes(self, kid: str) -> bytes | None:
        """Resolve kid against the key directory without sanitization."""
        try:
            return (self.keys_dir / kid).read_bytes()
        except OSError:
            return None

    def issue_refresh_token(
        self, username: str, family_id: str | None = None
    ) -> RefreshTokenRecord:
        record = RefreshTokenRecord(
            token=secrets.token_urlsafe(32),
            username=username,
            family_id=family_id or uuid.uuid4().hex,
        )
        with self.lock:
            self.refresh_tokens[record.token] = record
        return record

    def revoke_family(self, family_id: str) -> None:
        with self.lock:
            for record in self.refresh_tokens.values():
                if record.family_id == family_id:
                    record.revoked = True

    def revoke_jti(self, jti: str, exp: int) -> None:
        with self.lock:
            self.revoked_jtis[jti] = int(exp)

    def is_jti_revoked(self, jti: str) -> bool:
        now = now_ts()
        with self.lock:
            expired = [key for key, exp in self.revoked_jtis.items() if int(exp) < now]
            for key in expired:
                del self.revoked_jtis[key]
            return jti in self.revoked_jtis
