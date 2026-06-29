"""Auth module for SQLite3-based user authentication."""
from .auth_db import AuthDB, AuthError

__all__ = ['AuthDB', 'AuthError']
