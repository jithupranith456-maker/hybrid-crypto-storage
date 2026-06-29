"""
SQLite3-backed user authentication database.

Handles user registration, login, and session token management.
"""

import sqlite3
import secrets
import logging
from pathlib import Path
from datetime import datetime

from werkzeug.security import generate_password_hash, check_password_hash


logger = logging.getLogger(__name__)

# Resolve the database path relative to the project root
_PROJECT_ROOT = Path(__file__).parent.parent.parent
DB_PATH = _PROJECT_ROOT / "data" / "users.db"

# In-memory token → user_id store  (lightweight; resets on server restart)
_active_tokens: dict[str, int] = {}


class AuthError(Exception):
    """Raised when an auth operation fails."""
    pass


class AuthDB:
    """SQLite3 user authentication manager."""

    # ------------------------------------------------------------------
    # Schema
    # ------------------------------------------------------------------

    CREATE_USERS_TABLE = """
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT    NOT NULL UNIQUE,
            email       TEXT    NOT NULL UNIQUE,
            password_hash TEXT  NOT NULL,
            created_at  TEXT    NOT NULL
        )
    """

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    @classmethod
    def init_db(cls) -> None:
        """Create the database and users table if they don't exist."""
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        with cls._connect() as conn:
            conn.execute(cls.CREATE_USERS_TABLE)
        logger.info(f"Auth DB initialised at {DB_PATH}")

    @classmethod
    def _connect(cls) -> sqlite3.Connection:
        conn = sqlite3.connect(str(DB_PATH))
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------
    # User management
    # ------------------------------------------------------------------

    @classmethod
    def create_user(cls, username: str, email: str, password: str) -> dict:
        """
        Register a new user.

        Returns the new user record (without password_hash).
        Raises AuthError if username or email already exists.
        """
        username = username.strip()
        email = email.strip().lower()

        if not username or not email or not password:
            raise AuthError("Username, email and password are required.")

        if len(password) < 6:
            raise AuthError("Password must be at least 6 characters.")

        password_hash = generate_password_hash(password)
        created_at = datetime.utcnow().isoformat()

        try:
            with cls._connect() as conn:
                cursor = conn.execute(
                    "INSERT INTO users (username, email, password_hash, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (username, email, password_hash, created_at)
                )
                user_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            msg = str(exc)
            if "username" in msg:
                raise AuthError(f"Username '{username}' is already taken.")
            if "email" in msg:
                raise AuthError(f"Email '{email}' is already registered.")
            raise AuthError("Registration failed — please try again.")

        logger.info(f"New user registered: {username} (id={user_id})")
        return {"id": user_id, "username": username, "email": email, "created_at": created_at}

    @classmethod
    def verify_login(cls, username: str, password: str) -> dict:
        """
        Verify login credentials.

        Returns the user record on success.
        Raises AuthError on bad credentials.
        """
        username = username.strip()
        with cls._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()

        if row is None or not check_password_hash(row["password_hash"], password):
            raise AuthError("Invalid username or password.")

        logger.info(f"User logged in: {username}")
        return {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "created_at": row["created_at"],
        }

    @classmethod
    def get_user_by_id(cls, user_id: int) -> dict | None:
        """Return user dict by id, or None if not found."""
        with cls._connect() as conn:
            row = conn.execute(
                "SELECT id, username, email, created_at FROM users WHERE id = ?",
                (user_id,)
            ).fetchone()
        if row is None:
            return None
        return dict(row)

    # ------------------------------------------------------------------
    # Token management  (simple in-memory store)
    # ------------------------------------------------------------------

    @classmethod
    def generate_token(cls, user_id: int) -> str:
        """Create and store a new session token for the user."""
        token = secrets.token_hex(32)
        _active_tokens[token] = user_id
        return token

    @classmethod
    def get_user_from_token(cls, token: str) -> dict | None:
        """Return the user dict for a valid token, or None."""
        user_id = _active_tokens.get(token)
        if user_id is None:
            return None
        return cls.get_user_by_id(user_id)

    @classmethod
    def revoke_token(cls, token: str) -> None:
        """Invalidate a session token (logout)."""
        _active_tokens.pop(token, None)
