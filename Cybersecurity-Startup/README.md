# Cybersecurity Startup: LogWatch + ThreatIntel + SecurityBridge

A small defensive-security learning project that shows how **two systems talk to each other through an API**.
It is made of three tiny Python services:

| Service | What it does | Port |
|---|---|---|
| **LogWatch** | Records simulated login attempts and raises an alert after 5 failed logins from one IP within 10 minutes | 8001 |
| **SecurityBridge** | The API in the middle: receives LogWatch's alert, asks ThreatIntel about the IP, returns the answer | 8000 |
| **ThreatIntel** | Looks an IP address up in a small demo reputation list and returns a risk score | 8002 |

```
 You (browser)                                   
      |                                          
      v                                          
 +----------+   POST /api/security/events   +----------------+   POST /api/investigate   +-------------+
 | LogWatch | ----------------------------> | SecurityBridge | ------------------------> | ThreatIntel |
 |  :8001   |  (JSON + X-API-Key header)    |     :8000      |        (JSON)             |    :8002    |
 |          | <---------------------------- |                | <------------------------ |             |
 +----------+     verdict (JSON)            +----------------+     verdict (JSON)        +-------------+
   logwatch.db                                                                            threatintel.db
```

The idea for students: **LogWatch never touches ThreatIntel's code or database.** It only sends a JSON message
and reads the JSON answer. That agreed message format is what an API is. Once you understand this project you can
build an API for your own needs.

> This project runs only on your own computer. It does not watch real devices, collect passwords, block anyone,
> or say anything about the real reputation of an IP address. All login events are typed in by you, and the
> reputation list is made-up demo data using reserved documentation addresses.

---

## 1. What you need

- **Python 3.10 or newer**
- A web browser
- A terminal (Ubuntu) or PowerShell / Command Prompt (Windows)
- An internet connection **once**, to download the packages

Check your Python version:

| Ubuntu | Windows |
|---|---|
| `python3 --version` | `python --version`  (or `py --version`) |

---

## 2. Install and run on **Ubuntu** (also works on Debian, Linux Mint, WSL)

### 2.1 One-time setup

```bash
# 1) Install Python and the virtual-environment tool (skip if already installed)
sudo apt update
sudo apt install python3 python3-venv python3-pip

# 2) Go into the project folder (change the path to where you unzipped it)
cd ~/Desktop/Cybersecurity-Startup

# 3) Create a virtual environment (a private box for this project's packages)
python3 -m venv .venv

# 4) Turn the virtual environment ON  (your prompt will start with "(.venv)")
source .venv/bin/activate

# 5) Install the packages
pip install -r requirements.txt
```

### 2.2 Start the three services

You need **three terminal windows** (Ctrl+Alt+T opens a new one). In **each** one, run these two lines first:

```bash
cd ~/Desktop/Cybersecurity-Startup
source .venv/bin/activate
```

Then, one command per terminal:

```bash
# Terminal 1 - SecurityBridge
uvicorn SecurityBridge.main:app --reload --port 8000
```
```bash
# Terminal 2 - ThreatIntel
uvicorn ThreatIntel.app:app --reload --port 8002
```
```bash
# Terminal 3 - LogWatch
uvicorn LogWatch.app:app --reload --port 8001
```

Each terminal should say `Uvicorn running on http://127.0.0.1:...` and `Application startup complete`.
**Leave all three open.** Stop a service with `Ctrl+C`.

### 2.3 Next time

You do not need to install again. Just open three terminals, activate the environment, and run the three commands.

---

## 3. Install and run on **Windows 10 / 11**

### 3.1 One-time setup

1. **Install Python** from <https://www.python.org/downloads/windows/>.
   On the first installer screen, **tick "Add python.exe to PATH"**, then click *Install Now*.
2. Unzip the project, for example to `C:\Users\YourName\Desktop\Cybersecurity-Startup`.
3. Open **PowerShell** (Start menu, type *PowerShell*).

```powershell
# 1) Go into the project folder (change the path to where you unzipped it)
cd $HOME\Desktop\Cybersecurity-Startup

# 2) Create a virtual environment
python -m venv .venv

# 3) Turn it ON  (your prompt will start with "(.venv)")
.\.venv\Scripts\Activate.ps1

# 4) Install the packages
pip install -r requirements.txt
```

> **If step 3 shows "running scripts is disabled on this system":** run this once, then repeat step 3.
> It only changes the current PowerShell window:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> ```
> **Or use Command Prompt (cmd) instead** - it has no such restriction. Activate with:
> `.venv\Scripts\activate.bat`

> If `python` is not recognised, try `py` instead: `py -m venv .venv`.

### 3.2 Start the three services

You need **three PowerShell windows**. In **each** one, run these two lines first:

```powershell
cd $HOME\Desktop\Cybersecurity-Startup
.\.venv\Scripts\Activate.ps1
```

Then, one command per window:

```powershell
# Window 1 - SecurityBridge
uvicorn SecurityBridge.main:app --reload --port 8000
```
```powershell
# Window 2 - ThreatIntel
uvicorn ThreatIntel.app:app --reload --port 8002
```
```powershell
# Window 3 - LogWatch
uvicorn LogWatch.app:app --reload --port 8001
```

If Windows Firewall asks whether to allow Python, choose **Private networks** only (these services must stay on
your own computer). **Leave all three windows open.** Stop a service with `Ctrl+C`.

### 3.3 Next time

Open three windows, activate the environment, and run the three commands. No new install is needed.

---

## 4. Open the pages

| What | Address |
|---|---|
| LogWatch dashboard | <http://127.0.0.1:8001> |
| ThreatIntel dashboard | <http://127.0.0.1:8002> |
| SecurityBridge API docs (try the API from the browser) | <http://127.0.0.1:8000/docs> |
| LogWatch API docs | <http://127.0.0.1:8001/docs> |
| ThreatIntel API docs | <http://127.0.0.1:8002/docs> |

### Quick test (2 minutes)

1. Open the LogWatch dashboard: <http://127.0.0.1:8001>
2. Leave the IP as `198.51.100.23`, outcome **Failed login**, and click **Record event** **five times**.
3. After the fifth click an alert appears under **Security alerts** with ThreatIntel's answer (`high`, score `85`).
4. Open <http://127.0.0.1:8002> to see the same investigation in ThreatIntel's history.
5. Try another IP such as `8.8.8.8` - it is not in the demo list, so the result is `low`.

### See what happens when a service is down

Stop ThreatIntel (`Ctrl+C` in its window), then record five failed logins from a new IP such as `192.0.2.10`.
LogWatch still saves the alert but shows an error, because the chain is broken. Start ThreatIntel again.
(Note: that alert is not re-sent automatically - a real system would add retries or a queue.)

---

## 5. Optional: change the settings

The defaults work without any setup. To change them, use environment variables:

| Variable | Meaning | Default |
|---|---|---|
| `SECURITY_API_KEY` | Shared secret between LogWatch and SecurityBridge (must match in both) | `change-this-demo-key` |
| `BRIDGE_URL` | Where LogWatch finds SecurityBridge | `http://127.0.0.1:8000` |
| `THREATINTEL_URL` | Where SecurityBridge finds ThreatIntel | `http://127.0.0.1:8002` |

Set them **in each window, before starting the services** (Python does not read `.env` files by itself).

**Ubuntu**

```bash
export SECURITY_API_KEY="my-own-secret-123"
# or load everything from the .env file you made with: cp .env.example .env
set -a; source .env; set +a
```

**Windows PowerShell**

```powershell
$env:SECURITY_API_KEY = "my-own-secret-123"
```

**Windows Command Prompt**

```bat
set SECURITY_API_KEY=my-own-secret-123
```

These last only for that window. Never put real secrets in code or share your `.env` file.

---

## 6. Try the APIs without the dashboard

The same requests the dashboard sends, typed by hand. Run them in a fourth terminal.

**Ubuntu / macOS (curl)**

```bash
# Record one failed login in LogWatch
curl -X POST http://127.0.0.1:8001/api/events \
  -H "Content-Type: application/json" \
  -d '{"username":"demo-user","ip_address":"198.51.100.23","outcome":"failed"}'

# Ask ThreatIntel about an IP directly
curl -X POST http://127.0.0.1:8002/api/investigate \
  -H "Content-Type: application/json" \
  -d '{"ip_address":"203.0.113.50"}'
```

**Windows PowerShell**

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8001/api/events `
  -ContentType "application/json" `
  -Body '{"username":"demo-user","ip_address":"198.51.100.23","outcome":"failed"}'

Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8002/api/investigate `
  -ContentType "application/json" `
  -Body '{"ip_address":"203.0.113.50"}'
```

**Python (works the same on both systems)** - this is how a program calls an API:

```python
import requests
r = requests.post("http://127.0.0.1:8002/api/investigate",
                  json={"ip_address": "198.51.100.23"}, timeout=5)
print(r.status_code, r.json())
```

Or open any `/docs` page above, click an endpoint, press **Try it out** and **Execute**.

---

## 7. API reference

### LogWatch - port 8001
- `GET /api/events` - the 100 newest login events
- `POST /api/events` - record an event: `{"username": "...", "ip_address": "...", "outcome": "success" | "failed"}`
- `GET /api/alerts` - the 50 newest alerts
- `GET /api/stats` - the four dashboard counters
- `GET /health` - is the service alive?

### SecurityBridge - port 8000
- `POST /api/security/events` - needs the header `X-API-Key`. Receives an event, asks ThreatIntel, returns both.
- `GET /health`

### ThreatIntel - port 8002
- `POST /api/investigate` - `{"ip_address": "..."}` returns a risk level, score and reason
- `GET /api/investigations` - the 100 newest investigations
- `GET /health`

### Status codes you will meet
| Code | Meaning here |
|---|---|
| 200 | It worked |
| 401 | Missing or wrong API key (SecurityBridge) |
| 422 | The data you sent is not valid (bad IP, bad outcome, too long...) |
| 502 | SecurityBridge is fine but ThreatIntel behind it is not answering |

---

## 8. Troubleshooting

| Problem | Fix |
|---|---|
| `uvicorn: command not found` (Ubuntu) or `'uvicorn' is not recognized` (Windows) | The virtual environment is not active. Run the activate line again - the prompt must start with `(.venv)`. |
| `ModuleNotFoundError: No module named 'LogWatch'` | You are in the wrong folder. `cd` into `Cybersecurity-Startup` (the folder that contains `LogWatch`, `ThreatIntel` and `SecurityBridge`) and run the command again. |
| `ModuleNotFoundError: No module named 'fastapi'` | Packages are not installed in this environment. Activate it and run `pip install -r requirements.txt`. |
| `Address already in use` / `error while attempting to bind` | That port is taken, often by a service you forgot to stop. Close the old window with `Ctrl+C`, or use another port (and update `BRIDGE_URL` / `THREATINTEL_URL` to match). |
| Alert says *Could not contact SecurityBridge* | SecurityBridge (port 8000) is not running, or ThreatIntel (port 8002) is down. Start the missing service. |
| Alert says *Invalid or missing API key* (401) | `SECURITY_API_KEY` differs between the windows. Set the same value in LogWatch and SecurityBridge, or set it in neither. |
| Page shows *Internal Server Error* | Look at the terminal of that service; the real error is printed there. (An older version of this project had a template bug that caused this on new installs; it is fixed here.) |
| Windows: `Activate.ps1 cannot be loaded` | See the execution-policy note in section 3.1, or use Command Prompt. |
| Start fresh | Stop all services, delete `LogWatch/logwatch.db` and `ThreatIntel/threatintel.db`, start again. They are recreated automatically. |

---

## 9. Where to read the code

Every file has comments written for students. Suggested reading order:

1. `ThreatIntel/app.py` - the simplest API: receive JSON, check it, answer JSON.
2. `SecurityBridge/main.py` - an API that also **calls** another API, and checks an API key.
3. `LogWatch/app.py` - the detection rule, and how an alert is sent.
4. `*/database.py` - tiny SQLite helpers (one file per service, no database server).
5. `*/static/app.js` - how the web pages talk to the same APIs with `fetch`.

```text
Cybersecurity-Startup/
├── LogWatch/
│   ├── app.py              API + detection rule + calls SecurityBridge
│   ├── database.py         SQLite: events and alerts tables
│   ├── templates/index.html
│   └── static/ (app.js, style.css)
├── ThreatIntel/
│   ├── app.py              API: investigate an IP
│   ├── database.py         SQLite: investigations table
│   ├── templates/index.html
│   └── static/ (app.js, style.css)
├── SecurityBridge/
│   └── main.py             API in the middle, checks the API key
├── requirements.txt
├── .env.example
└── README.md
```

## 10. Ideas for students to build next

1. Add a new endpoint to ThreatIntel, for example `GET /api/investigations/{id}` for one record.
2. Add a new rule to LogWatch, for example "login from a new IP right after 3 failures".
3. Make the alert text on the dashboard readable (show only the risk level and score).
4. Add automatic retries when SecurityBridge is down (the timeout is already there).
5. Write automated tests for the detection rule.
6. Add the API key check to ThreatIntel too, so it cannot be called directly.
7. Replace the demo list with a real threat-intelligence service, with its key stored outside the code.

## 11. Safety notes

This is a local learning prototype, not a production security product. Before any real use you would need:
a strong secret stored securely, HTTPS, real user logins and permissions, rate limiting, retries and a queue for
reliable delivery, tests, logging and monitoring, and a real threat-intelligence source. Keep all three services on
`127.0.0.1` while learning, and only test systems you own or are allowed to test.
