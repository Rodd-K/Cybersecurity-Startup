"""
ThreatIntel database helper.

SQLite keeps everything in ONE file (threatintel.db) next to this script, so
there is no database server to install. The file is created automatically
the first time the service starts.
"""

import sqlite3
from pathlib import Path

# Same folder as this file, file name "threatintel.db".
DB_PATH = Path(__file__).with_name("threatintel.db")


def connect():
    """Open a connection. row_factory=Row lets us read columns by name
    (row["ip_address"]) instead of by position (row[1])."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Create the table if it does not exist yet. Safe to run every start."""
    with connect() as conn:     # "with" saves (commits) the change automatically
        conn.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,      -- 1, 2, 3 ... added by SQLite
                ip_address TEXT NOT NULL,
                risk_level TEXT NOT NULL,                  -- low / medium / high
                risk_score INTEGER NOT NULL,               -- 0 to 100
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))   -- UTC time, filled in for us
            )
        """)
