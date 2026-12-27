"""SQLite helpers. Every query uses ? parameters, which prevents SQL injection."""
import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = Path(__file__).with_name("schema.sql")


def connect(path):
    # isolation_level=None lets us write BEGIN / COMMIT ourselves
    con = sqlite3.connect(path, isolation_level=None, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_error=None):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def create_tables(path):
    con = connect(path)
    con.executescript(SCHEMA.read_text(encoding="utf-8"))
    con.close()


def upgrade(path):
    """Add the new column to a database made by an older version."""
    con = connect(path)
    columns = [r[1] for r in con.execute("PRAGMA table_info(users)")]
    if columns and "session_version" not in columns:
        con.execute("ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0")
    con.executescript("""
        CREATE TABLE IF NOT EXISTS auth_attempts (
            id INTEGER PRIMARY KEY, client_key TEXT NOT NULL, attempted_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_auth_attempts_client_time
            ON auth_attempts(client_key, attempted_at);
    """)
    con.close()


def log(actor, action):
    get_db().execute("INSERT INTO audit_log (actor, action) VALUES (?, ?)", (actor, action))
