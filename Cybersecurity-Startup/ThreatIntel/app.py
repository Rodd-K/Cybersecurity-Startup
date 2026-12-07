"""
ThreatIntel  (port 8002)
========================
Answers one question: "Is this IP address known to be risky?"

    LogWatch  --->  SecurityBridge  --->  ThreatIntel  (this file)

It has two faces:
  * a web page (GET /)                  for people
  * a JSON API (POST /api/investigate)  for other programs

IMPORTANT: the reputation list below is a tiny made-up demo. A real product
would ask a professional threat-intelligence service instead.

Run it with:   uvicorn ThreatIntel.app:app --reload --port 8002
Docs page:     http://127.0.0.1:8002/docs
"""

from ipaddress import ip_address        # Python's built-in IP address checker
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from .database import connect, init_db   # our small SQLite helper (database.py)

# Folder that contains this file. Using it means the app finds its templates
# and static files no matter which folder you start it from.
BASE_DIR = Path(__file__).resolve().parent

app = FastAPI(title="ThreatIntel", description="Demonstration IP reputation investigation service")

# Serve style.css and app.js from the "static" folder at the URL /static/...
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
# Jinja2 turns files in "templates" into HTML pages.
templates = Jinja2Templates(directory=BASE_DIR / "templates")

# ---------------------------------------------------------------------------
# The demo "threat list": IP -> (risk score 0-100, level, explanation).
# These are documentation/test addresses reserved for examples (RFC 5737),
# so they never belong to a real person or company.
# ---------------------------------------------------------------------------
DEMO_REPUTATION = {
    "198.51.100.23": (85, "high", "Listed in the project's demonstration risk list."),
    "203.0.113.50": (65, "medium", "Listed in the project's demonstration watch list."),
}


class InvestigationRequest(BaseModel):
    """The JSON a caller must send:  {"ip_address": "198.51.100.23"}"""
    ip_address: str


def investigate(ip_text: str):
    """Look up one IP, save the result to the database, and return it."""

    # 1. Make sure the text really is an IP address.
    try:
        parsed = ip_address(ip_text)
    except ValueError:
        # 422 = "I understood the request but the data is not valid".
        raise HTTPException(status_code=422, detail="Invalid IP address")

    # 2. Normalise it so different spellings match the same entry
    #    (e.g. IPv6 "2001:DB8:0:0:0:0:0:1" becomes "2001:db8::1").
    normalized = str(parsed)

    # 3. Look it up. Not in the list does NOT mean safe - we say so.
    if normalized in DEMO_REPUTATION:
        score, level, reason = DEMO_REPUTATION[normalized]
    else:
        score, level, reason = 5, "low", "No match in the local demonstration list; this does not prove the IP is safe."

    # 4. Save every investigation (history shown on the web page).
    #    The "?" placeholders keep the SQL safe from SQL injection.
    with connect() as conn:
        cursor = conn.execute("""
            INSERT INTO investigations (ip_address, risk_level, risk_score, reason)
            VALUES (?, ?, ?, ?)
        """, (normalized, level, score, reason))
        record_id = cursor.lastrowid          # id of the row we just added

    # 5. This dictionary becomes the JSON answer.
    return {
        "id": record_id,
        "ip_address": normalized,
        "risk_level": level,
        "risk_score": score,
        "reason": reason,
        "source": "local_demo_list",
    }


@app.on_event("startup")
def startup():
    """Runs once when the server starts: make sure the database table exists."""
    init_db()


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    """The web page. FIX: newer Starlette wants (request, template_name) in
    this order. The old form  TemplateResponse("index.html", {"request": ...})
    crashed with a 500 error on a fresh install."""
    return templates.TemplateResponse(request, "index.html")


@app.get("/health")
def health():
    """'Are you alive?' check."""
    return {"service": "ThreatIntel", "status": "ok"}


@app.post("/api/investigate")
def investigate_endpoint(payload: InvestigationRequest):
    """API door: another program sends an IP, gets a verdict back."""
    return investigate(payload.ip_address)


@app.get("/api/investigations")
def list_investigations():
    """Return the 100 most recent investigations, newest first."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM investigations ORDER BY id DESC LIMIT 100"
        ).fetchall()
    return [dict(row) for row in rows]      # sqlite rows -> plain dicts -> JSON
