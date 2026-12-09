# SOC Log Monitoring & Threat Detection System

A beginner-friendly cybersecurity project that works like a tiny **SIEM** (Security Information and Event Management) tool. You upload Linux SSH authentication logs, the app finds suspicious login behaviour, and you manage each finding as an **incident** the way a SOC analyst does.

> **Safe by design.** Everything runs locally on your own computer. The sample logs are simulated text files that use reserved documentation IP addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`). The project only *reads* log files. It never scans, attacks or connects to anything.

**Tech stack:** Python 3 · Flask · SQLite · HTML / CSS / JavaScript · Bootstrap 5 · Chart.js · ReportLab

---

## 1. What does this project do? (plain English)

Every time someone tries to log in to a Linux server over SSH, the server writes a line in a log file (`/var/log/auth.log`). For example:

```
Dec  7 02:14:09 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 51822 ssh2
```

That line says: *at 02:14:09, someone at IP 203.0.113.45 tried the password for `root` and got it wrong.*

One failed login is normal (a typo). Forty failed logins in three minutes from one address is **an attacker guessing passwords**. Nobody can read thousands of log lines by hand, so this project:

1. **Reads** the log file you upload.
2. **Parses** each line into structured data (time, IP, username, success or failure).
3. **Detects** suspicious patterns using simple rules.
4. **Raises alerts** with a severity (LOW / MEDIUM / HIGH), the reason, and a recommended action.
5. **Tracks incidents** so an analyst can mark them Open, Investigating or Resolved and write notes.
6. **Exports** a report as CSV or PDF.

## 2. Features

| # | Feature | Where |
|---|---------|-------|
| 1 | Dark, responsive SOC dashboard (works on phones) | Dashboard |
| 2 | Total events, failed logins, successful logins, suspicious IPs, critical alerts | Dashboard cards |
| 3 | Charts: activity over time, alerts by severity, top attacking IPs | Dashboard |
| 4 | Upload `.log` / `.txt` files with drag and drop | Upload Logs |
| 5 | One-click analysis of bundled sample logs | Upload Logs |
| 6 | Three detection rules (see section 5) | `detector.py` |
| 7 | Alerts show timestamp, IP, username, reason, recommended action | Alerts & Incidents |
| 8 | Incident status: Open, Investigating, Resolved | Alerts & Incidents |
| 9 | Analyst investigation notes, plus related log events as evidence | Incident page |
| 10 | Filter and search alerts (severity, status, IP, user) | Alerts & Incidents |
| 11 | Export CSV and PDF (respects your filters) | Alerts & Incidents, sidebar |
| 12 | Delete an upload or clear all data | Upload Logs, Dashboard |
| 13 | MITRE ATT&CK technique mapped to every alert | Incident page |

## 3. Project structure

```
soc-log-monitor/
├── app.py                  # Flask web app: routes, upload handling, CSV/PDF export
├── database.py             # SQLite: creates tables automatically, all queries
├── parser.py               # Turns raw log lines into structured events
├── detector.py             # Detection rules that generate alerts
├── test_app.py             # Automated tests (python test_app.py)
├── requirements.txt        # Python packages needed
├── README.md
├── LICENSE
├── .gitignore
├── templates/              # HTML pages (Jinja2)
│   ├── base.html           #   shared layout and navigation
│   ├── dashboard.html
│   ├── upload.html
│   ├── alerts.html
│   ├── alert_detail.html
│   └── error.html
├── static/
│   ├── css/style.css       # dark SOC theme
│   └── js/
│       ├── main.js         # drag and drop, confirmations, clickable rows
│       └── dashboard.js    # draws the charts
├── sample_logs/            # simulated Linux auth logs
│   ├── auth_normal.log
│   ├── auth_bruteforce.log
│   ├── auth_compromise.log
│   └── auth_full_demo.log
├── tools/generate_sample_logs.py   # recreates the sample logs
└── uploads/                # copies of files you upload (created automatically)
```

The database file `soc_monitor.db` is **created automatically** the first time you start the app.

## 4. How the code fits together

```
 Log file ──► parser.py ──► detector.py ──► database.py (SQLite) ──► app.py ──► Browser
 (upload)    "what         "is this        "store events,          "web pages,   dashboard,
              happened?"    suspicious?"    alerts, notes"          exports"      incidents
```

- **parser.py** uses regular expressions to recognise `Failed password`, `Accepted password / publickey` and `Invalid user` lines. Other lines (cron, systemd) are counted as *skipped*.
- **detector.py** groups events by IP and username and uses a sliding time window to find bursts.
- **database.py** has four tables: `uploads`, `events`, `alerts`, `notes`. Deleting an upload automatically deletes everything linked to it.
- **app.py** connects everything and serves the pages.

## 5. Detection rules

Thresholds live in the `CONFIG` dictionary at the top of `detector.py`.

| Rule | Trigger | Severity |
|------|---------|----------|
| **Repeated Failed Logins** | Same IP and same username fail **3-4** times in 10 min | LOW |
| | ...fail **5 or more** times in 10 min | MEDIUM |
| **Possible Brute-Force Login** | Same IP has **10+** failures (any usernames) in 10 min. 5+ different usernames is labelled *password spraying* | HIGH |
| **Successful Login After Multiple Failures** | A successful login from an IP with **3-4** failures in the previous 30 min | MEDIUM |
| | ...with **5 or more** failures in the previous 30 min (account may be compromised) | HIGH |

Why these matter: brute force and password spraying map to MITRE ATT&CK **T1110**, and a successful login with a guessed password maps to **T1078 (Valid Accounts)**, which is the moment an attack becomes a real breach.

If an IP already triggers the brute-force rule, the weaker "repeated failures" alert for that IP is suppressed to avoid duplicate noise.

## 6. Installation on Windows

### Step 1: Install Python
1. Download Python 3.10 or newer from <https://www.python.org/downloads/>.
2. Run the installer and **tick "Add python.exe to PATH"** on the first screen, then click *Install Now*.
3. Open **PowerShell** (press the Windows key, type `PowerShell`, press Enter) and check:
   ```powershell
   python --version
   ```
   You should see `Python 3.x.x`. If Windows opens the Microsoft Store instead, reinstall Python with the PATH box ticked.

### Step 2: Get the project
Either download the ZIP from GitHub and extract it, or:
```powershell
git clone https://github.com/<your-username>/soc-log-monitor.git
cd soc-log-monitor
```
If you extracted a ZIP, move into the folder, for example:
```powershell
cd C:\Users\YourName\Downloads\soc-log-monitor
```

### Step 3: Create a virtual environment (recommended)
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```
Your prompt now starts with `(venv)`.

> **If PowerShell says "running scripts is disabled":** run
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, answer `Y`, then activate again.
> Or use Command Prompt (cmd) and run `venv\Scripts\activate.bat` instead.

### Step 4: Install the dependencies
```powershell
python -m pip install -r requirements.txt
```

### Step 5: Run the app
```powershell
python app.py
```
Open **http://127.0.0.1:5000** in your browser. Stop the server with `Ctrl + C`.

### Step 6 (optional): Run the tests
```powershell
python test_app.py
```

> The dashboard loads Bootstrap, icons, fonts and Chart.js from a CDN, so you need an internet connection for the best look. Without it the app still works, but charts and styling may be missing.

### Troubleshooting

| Problem | Fix |
|---------|-----|
| `'python' is not recognized` | Reinstall Python with *Add to PATH* ticked, or try `py` instead of `python` |
| `No module named flask` | Activate the venv, then run `python -m pip install -r requirements.txt` |
| `Address already in use` | Another program uses port 5000. Change `port=5000` at the bottom of `app.py` |
| PDF export fails | Run `python -m pip install reportlab` |
| Want a fresh start | Stop the app, delete `soc_monitor.db`, start again (or use *Clear all data*) |

## 7. Quick demo (2 minutes)

1. Start the app and open the dashboard. It shows **NO DATA**.
2. Go to **Upload Logs**, click **Analyze** next to `auth_full_demo.log`.
3. The dashboard now shows failed logins, suspicious IPs and a **CRITICAL** posture banner.
4. Open **Alerts & Incidents**. Click the HIGH alert *Successful Login After Multiple Failures* for `admin`.
5. Click **Investigating**, write a note such as *"Checked source IP, no business reason to access. Reset password and blocked IP."*, then click **Resolved**.
6. Click **Export PDF** and **Export CSV** and open the reports.
7. Try `auth_normal.log`. It produces **zero alerts**, which shows the rules do not cry wolf.

### What the sample logs contain

| File | Scenario | Expected result |
|------|----------|-----------------|
| `auth_normal.log` | Normal logins, one typo | 0 alerts |
| `auth_bruteforce.log` | 42 fast failures from `203.0.113.45`, password spraying from `192.0.2.77`, slow guessing from `198.51.100.23`, 3 failures from `198.51.100.88` | 2 HIGH, 1 MEDIUM, 1 LOW |
| `auth_compromise.log` | 12 failures then success for `admin`; 4 failures then success for `bob`; a harmless typo from the office | HIGH brute force, HIGH + MEDIUM success-after-failure, 1 LOW |
| `auth_full_demo.log` | All of the above | 8 alerts |

Run `python tools/generate_sample_logs.py` to regenerate them with dates relative to today.

## 8. Using your own logs

Upload a copy of `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL/CentOS). Both classic syslog timestamps (`Dec  7 02:14:09`) and ISO timestamps (`2026-12-07T02:14:09+00:00`) are understood. Syslog lines have no year, so the current year is assumed.

## 9. Security features of the app itself

- CSRF token on every form that changes data
- Only `.log` / `.txt` uploads, 5 MB limit, filenames sanitised with `secure_filename`
- Sample files can only be loaded from a fixed whitelist (no path traversal)
- Parameterised SQL everywhere (no SQL injection) and Jinja auto-escaping (no XSS from log content)
- Redirect targets restricted to local paths
- Friendly error messages instead of stack traces

## 10. Interview talking points (SOC Analyst fresher)

- **What problem does it solve?** Turns thousands of raw auth log lines into a short, prioritised list of incidents.
- **Explain brute force vs password spraying.** Brute force hammers one account; spraying tries a few common passwords across many accounts to dodge lockouts. The detector flags both.
- **Why is "success after failures" the most important alert?** It is the point where the attacker may have gotten in, so it moves from *attempt* to *possible compromise*.
- **What would you do with a HIGH alert?** Verify the source IP, check whether the login succeeded, look at what the account did afterwards, reset credentials, kill sessions, block the IP, document it in notes, then resolve.
- **False positives:** a user mistyping a password three times, or a shared office NAT address. This is why the thresholds are configurable and severities are graded.
- **Incident lifecycle:** Open → Investigating → Resolved, with notes as the audit trail.
- **MITRE ATT&CK:** T1110 Brute Force, T1078 Valid Accounts.
- **Design choices:** sliding-window detection, rule suppression to cut duplicates, normalised data model with cascading deletes, CSRF protection.

## 11. Limitations and ideas for improvement

- Reads uploaded files only; no live log streaming
- Detects SSH events only (no sudo, web server or Windows event logs)
- No IP geolocation or threat-intelligence lookups (for example AbuseIPDB)
- No user login for the dashboard (it is meant for local use; do not expose it to the internet)
- Ideas: email alerts, Windows Event Log (4625 / 4624) support, GeoIP map, fail2ban-style blocklist export, Docker image

## 12. Publishing to GitHub

```powershell
git init
git add .
git commit -m "SOC Log Monitoring & Threat Detection System"
git branch -M main
git remote add origin https://github.com/<your-username>/soc-log-monitor.git
git push -u origin main
```

Tip: take screenshots of the dashboard, an incident page and a PDF report, save them in a `screenshots/` folder and link them near the top of this README. Recruiters love visuals.

## 13. Ethical use

This is a **defensive** learning project. Only analyse logs from systems you own or are authorised to review. Never use security knowledge against systems you do not have permission to test.

## License

MIT, see [LICENSE](LICENSE).
