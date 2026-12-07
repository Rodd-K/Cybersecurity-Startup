"""
SecurityBridge  (port 8000)
===========================
The "middle man" API of the project.

    LogWatch  --->  SecurityBridge  --->  ThreatIntel
   (detects)        (this file)           (investigates)

What it does, step by step:
  1. LogWatch sends a security event (JSON) to  POST /api/security/events
  2. We check the secret API key in the X-API-Key header
  3. We ask ThreatIntel to investigate the IP address in the event
  4. We send the event plus ThreatIntel's answer back to LogWatch

Why have a bridge at all?
  LogWatch does not need to know ThreatIntel exists. If ThreatIntel moves
  or is replaced, only this file changes. This is the main idea of an API:
  systems talk through an agreed "contract" instead of touching each
  other's code or databases.

Run it with:   uvicorn SecurityBridge.main:app --reload --port 8000
Docs page:     http://127.0.0.1:8000/docs   (FastAPI builds this for free)
"""

import os
from datetime import datetime, timezone

import requests                                   # used to CALL another API
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, IPvAnyAddress

# ---------------------------------------------------------------------------
# Settings.  os.getenv(NAME, default) reads an environment variable and uses
# the default when it is not set.  That lets you change settings without
# editing the code (see .env.example and the README).
# ---------------------------------------------------------------------------
API_KEY = os.getenv("SECURITY_API_KEY", "change-this-demo-key")   # shared secret (demo only!)
THREATINTEL_URL = os.getenv("THREATINTEL_URL", "http://127.0.0.1:8002")

app = FastAPI(
    title="SecurityBridge",
    description="Receives LogWatch security events and requests ThreatIntel investigations."
)


class SecurityEvent(BaseModel):
    """
    The shape (the "contract") of the JSON that LogWatch must send us.
    FastAPI checks every request against this class automatically and
    answers 422 "Unprocessable" if a field is missing or invalid.
    """
    source: str = Field(min_length=1, max_length=80)         # who sent it, e.g. "LogWatch"
    event_type: str = Field(min_length=1, max_length=100)    # e.g. "repeated_failed_logins"
    ip_address: IPvAnyAddress                                # must be a real IPv4/IPv6 address
    username: str = Field(min_length=1, max_length=80)
    failed_count: int = Field(ge=1, le=10000)                # ge/le = greater/less-or-equal limits
    window_minutes: int = Field(ge=1, le=1440)               # 1440 minutes = 24 hours
    occurred_at: str | None = None                           # optional timestamp


@app.get("/health")
def health():
    """Tiny 'are you alive?' endpoint. Monitoring tools call this."""
    return {"service": "SecurityBridge", "status": "ok"}


@app.post("/api/security/events")
def receive_security_event(
    event: SecurityEvent,                          # the JSON body, already validated
    x_api_key: str | None = Header(default=None),  # reads the "X-API-Key" HTTP header
):
    """Receive an event, ask ThreatIntel about the IP, return both."""

    # --- Step 1: authentication ------------------------------------------
    # Only callers that know the shared secret may use this endpoint.
    # 401 = "Unauthorized".
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")

    # --- Step 2: call the other API --------------------------------------
    # timeout=5 means "give up after 5 seconds" so we never hang forever.
    try:
        response = requests.post(
            f"{THREATINTEL_URL}/api/investigate",
            json={"ip_address": str(event.ip_address)},
            timeout=5,
        )
        response.raise_for_status()      # turns 4xx/5xx replies into an exception
        investigation = response.json()
    except requests.RequestException as exc:
        # 502 = "Bad Gateway": WE are fine, the service behind us is not.
        raise HTTPException(status_code=502, detail=f"ThreatIntel service unavailable: {exc}")

    # --- Step 3: answer LogWatch -----------------------------------------
    return {
        "accepted": True,
        "event": event.model_dump(mode="json"),               # echo back what we received
        "received_at": datetime.now(timezone.utc).isoformat(),
        "investigation": investigation,                       # ThreatIntel's verdict
    }
