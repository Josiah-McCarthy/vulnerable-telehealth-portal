"""Database connection helper (no app imports, so security.py can use it)."""
import sqlite3

from app import config


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn
