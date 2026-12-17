import hashlib
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

MAX_TOKENS_PER_KIND = 256
MAX_PENDING_CALLBACKS = 16
MAX_DYNAMIC_CLIENTS = 128
PENDING_CALLBACK_TTL = 600


def token_hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


class OAuthTokenStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise ValueError("OAuth database must be a private regular file.")
        finally:
            os.close(fd)

        with closing(sqlite3.connect(path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    digest BLOB PRIMARY KEY,
                    binding BLOB NOT NULL,
                    kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
                    expires REAL NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS pending_callbacks (
                    client_id TEXT NOT NULL,
                    uri TEXT NOT NULL,
                    expires REAL NOT NULL,
                    PRIMARY KEY (client_id, uri)
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS dynamic_clients (
                    id TEXT PRIMARY KEY, digest TEXT, uri TEXT NOT NULL, expires REAL
                )
            """)

    def register(self, client_id, digest, uri, now):
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM dynamic_clients WHERE expires <= ?", (now,))
            if db.execute("SELECT count(*) FROM dynamic_clients").fetchone()[0] >= MAX_DYNAMIC_CLIENTS:
                # Never evict an authorized client to admit a public registration.
                removed = db.execute("""
                    DELETE FROM dynamic_clients WHERE id = (
                        SELECT id FROM dynamic_clients WHERE expires IS NOT NULL
                        ORDER BY expires, rowid LIMIT 1
                    )
                """)
                if not removed.rowcount:
                    return False
            db.execute("INSERT INTO dynamic_clients VALUES (?, ?, ?, ?)", (client_id, digest, uri, now + 3600))
            return True

    def registrations(self, now):
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            return db.execute("SELECT id, digest, uri FROM dynamic_clients WHERE expires IS NULL OR expires > ?",
                              (now,)).fetchall()

    def prune_bindings(self, bindings: list[bytes]) -> None:
        placeholders = ", ".join("?" for _ in bindings)
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute(f"DELETE FROM oauth_tokens WHERE binding NOT IN ({placeholders})", bindings)

    def access(self, token: str, now: float) -> tuple[bytes, float] | None:
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            return db.execute(
                "SELECT binding, expires FROM oauth_tokens WHERE digest = ? AND kind = 'access' AND expires > ?",
                (token_hash(token), now),
            ).fetchone()

    def issue(
        self, binding: bytes, access: str, access_expires: float, refresh: str,
        refresh_expires: float | None, now: float, client_id: str = "",
    ) -> str | None:
        """Insert an access token, with a new refresh token or after validating one in the same transaction."""
        access_digest, refresh_digest = token_hash(access), token_hash(refresh)
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM oauth_tokens WHERE expires <= ?", (now,))
            if refresh_expires is None:
                existing = db.execute(
                    "SELECT 1 FROM oauth_tokens WHERE digest = ? AND binding = ? AND kind = 'refresh'",
                    (refresh_digest, binding),
                ).fetchone()
                if existing is None:
                    return "invalid_grant"
            totals = dict(db.execute(
                "SELECT kind, count(*) FROM oauth_tokens WHERE binding = ? GROUP BY kind", (binding,),
            ))
            if totals.get("access", 0) >= MAX_TOKENS_PER_KIND or (
                refresh_expires is not None and totals.get("refresh", 0) >= MAX_TOKENS_PER_KIND
            ):
                return "temporarily_unavailable"
            db.execute("INSERT INTO oauth_tokens VALUES (?, ?, 'access', ?)",
                       (access_digest, binding, access_expires))
            if refresh_expires is not None:
                db.execute("UPDATE dynamic_clients SET expires = NULL WHERE id = ?", (client_id,))
                db.execute("INSERT INTO oauth_tokens VALUES (?, ?, 'refresh', ?)",
                           (refresh_digest, binding, refresh_expires))
        return None

    def remember_callback(self, client_id: str, uri: str, now: float) -> bool:
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM pending_callbacks WHERE expires <= ?", (now,))
            if db.execute("SELECT 1 FROM pending_callbacks WHERE client_id = ? AND uri = ?", (client_id, uri)).fetchone():
                return True
            count = db.execute("SELECT count(*) FROM pending_callbacks WHERE client_id = ?", (client_id,)).fetchone()[0]
            if count >= MAX_PENDING_CALLBACKS:
                return False
            db.execute("INSERT INTO pending_callbacks VALUES (?, ?, ?)", (client_id, uri, now + PENDING_CALLBACK_TTL))
        return True

    def pending_callbacks(self, client_id: str, now: float) -> list[str]:
        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            return [row[0] for row in db.execute(
                "SELECT uri FROM pending_callbacks WHERE client_id = ? AND expires > ? ORDER BY expires DESC",
                (client_id, now),
            )]

    def forget_callback(self, client_id: str, uri: str) -> None:
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            db.execute("DELETE FROM pending_callbacks WHERE client_id = ? AND uri = ?", (client_id, uri))
