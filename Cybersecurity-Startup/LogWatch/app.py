"""
LogWatch  (port 8001)
=====================
Records simulated login attempts and raises an alert when one IP address
fails to log in too many times in a short period.

    LogWatch (this file)  --->  SecurityBridge  --->  ThreatIntel

The detection rule (a "brute-force" guess detector):
    5 or more FAILED logins from the same IP within 10 minutes = suspicious.

When the rule fires, LogWatch becomes an API *client*: it sends the alert to
SecurityBridge and stores the answer. Everywhere else it is an API *server*
for its own dashboard.

No real passwords are collected. All events are typed in by you.

Run it with:   uvicorn LogWatch.app:app --reload --port 8001
Docs page:     http://127.0.0.1:8001/docs
"""

import os
from datetime import datetime, timezone
from pathlib import Path

import requests                                   # used to CALL SecurityBridge
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, IPvAnyAddress

from .database import connect, init_db

BASE_DIR = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Settings (can be changed with environment variables, see the README).
# ---------------------------------------------------------------------------
BRIDGE_URL = os.getenv("BRIDGE_URL", "http://127.0.0.1:8000")      # where SecurityBridge lives
API_KEY = os.getenv("SECURITY_API_KEY", "change-this-demo-key")    # must match SecurityBridge's key
FAILURE_THRESHOLD = 5     # how many failures make an IP suspicious
WINDOW_MINUTES = 10       # ...within how many minutes

app = FastAPI(title="LogWatch", description="Simulated login activity monitoring")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")   # css + js
templates = Jinja2Templates(directory=BASE_DIR / "templates")                      # html pages


class LoginEvent(BaseModel):
    """The JSON for one login attempt. Note: there is NO password field on purpose."""
    username: str = Field(min_length=1, max_length=80)
    ip_address: IPvAnyAddress          # rejects things like "999.1.1.1"
    outcome: str                       # must be "success" or "failed" (checked below)


@app.on_event("startup")
def startup():
    """Runs once at start-up: create the database tables if needed."""
    init_db()


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    """The web dashboard. FIX: newer Starlette wants (request, template_name)
    in this order. The old form  TemplateResponse("index.html", {"request": ...})
    crashed with a 500 error on a fresh install."""
    return templates.TemplateResponse(request, "index.html")


@app.get("/health")
def health():
    """'Are you alive?' check."""
    return {"service": "LogWatch", "status": "ok"}


@app.post("/api/events")
def create_event(event: LoginEvent):
    """Record one login attempt, run the detection rule, alert if needed."""

    # Only two outcomes are allowed. 422 = "your data is not valid".
    if event.outcome not in ("success", "failed"):
        raise HTTPException(status_code=422, detail="outcome must be 'success' or 'failed'")

    ip = str(event.ip_address)

    with connect() as conn:
        # --- 1. Save the event. The "?" placeholders stop SQL injection. ---
        cursor = conn.execute(
            "INSERT INTO events (username, ip_address, outcome) VALUES (?, ?, ?)",
            (event.username, ip, event.outcome)
        )
        event_id = cursor.lastrowid

        # --- 2. Count this IP's failures in the last 10 minutes. ---
        # datetime('now', '-10 minutes') is "ten minutes ago" in UTC, the
        # same clock used for created_at, so the comparison is fair.
        row = conn.execute("""
            SELECT COUNT(*) AS total
            FROM events
            WHERE ip_address = ?
              AND outcome = 'failed'
              AND created_at >= datetime('now', ?)
        """, (ip, f"-{WINDOW_MINUTES} minutes")).fetchone()
        failed_count = row["total"]

    alert_result = None

    # --- 3. Fire the alert exactly once: when the count REACHES the limit. ---
    # "==" (not ">=") means attempts 6, 7, 8 ... do not send duplicate alerts.
    if event.outcome == "failed" and failed_count == FAILURE_THRESHOLD:

        # This dictionary is the JSON "message" we send to SecurityBridge.
        payload = {
            "source": "LogWatch",
            "event_type": "repeated_failed_logins",
            "ip_address": ip,
            "username": event.username,
            "failed_count": failed_count,
            "window_minutes": WINDOW_MINUTES,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            # Call the other API. The API key travels in an HTTP header.
            response = requests.post(
                f"{BRIDGE_URL}/api/security/events",
                json=payload,
                headers={"X-API-Key": API_KEY},
                timeout=5,                       # never wait more than 5 seconds
            )
            response.raise_for_status()          # 4xx / 5xx become an exception
            alert_result = response.json()
        except requests.RequestException as exc:
            # The bridge (or ThreatIntel behind it) is down or refused us.
            # We still record the alert, with the error text, so it is not lost silently.
            alert_result = {"error": f"Could not contact SecurityBridge: {exc}"}

        # Save the alert (success answer OR error text) in both cases.
        with connect() as conn:
            conn.execute(
                "INSERT INTO alerts (ip_address, failed_count, investigation) VALUES (?, ?, ?)",
                (ip, failed_count, str(alert_result))
            )

    # --- 4. Reply to whoever sent the event (the dashboard or another program). ---
    return {
        "id": event_id,
        "recorded": True,
        "failed_attempts_in_window": failed_count,
        "threshold": FAILURE_THRESHOLD,
        "suspicious": failed_count >= FAILURE_THRESHOLD,
        "bridge_result": alert_result,          # None unless an alert was just sent
    }


@app.get("/api/events")
def list_events():
    """The 100 newest login events (newest first)."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/api/alerts")
def list_alerts():
    """The 50 newest alerts (newest first)."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/api/stats")
def stats():
    """The four numbers shown at the top of the dashboard."""
    with connect() as conn:
        total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        failed = conn.execute("SELECT COUNT(*) FROM events WHERE outcome='failed'").fetchone()[0]
        success = total - failed
        suspicious = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    return {
        "total_attempts": total,
        "failed_logins": failed,
        "successful_logins": success,
        "suspicious_ips": suspicious,
    }
