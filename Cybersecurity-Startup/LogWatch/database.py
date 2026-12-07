"""
LogWatch database helper.

One SQLite file (logwatch.db) next to this script holds two tables:
  events - every simulated login attempt
  alerts - every time the "5 failures in 10 minutes" rule fired
The file is created automatically the first time the service starts.
"""

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("logwatch.db")


def connect():
    """Open a connection; rows can be read by column name."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create both tables if they are missing. Safe to run on every start."""
    with connect() as conn:     # "with" commits (saves) when the block ends
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                -- the database itself refuses any value except these two
                outcome TEXT NOT NULL CHECK(outcome IN ('success', 'failed')),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))   -- UTC
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                failed_count INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                investigation TEXT      -- SecurityBridge's answer (or the error), stored as text
            )
        """)
