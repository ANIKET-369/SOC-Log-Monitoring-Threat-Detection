"""
database.py - SQLite storage layer for the SOC Log Monitoring & Threat Detection System.

Everything that touches the database lives in this file so the rest of the
project never has to write SQL. The database file is created automatically
the first time the app starts (see init_db()).
"""

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "soc_monitor.db")

VALID_STATUSES = ("Open", "Investigating", "Resolved")
VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH")

SCHEMA = """
CREATE TABLE IF NOT EXISTS uploads (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    filename      TEXT    NOT NULL,
    uploaded_at   TEXT    NOT NULL,
    total_lines   INTEGER NOT NULL DEFAULT 0,
    parsed_events INTEGER NOT NULL DEFAULT 0,
    skipped_lines INTEGER NOT NULL DEFAULT 0,
    alert_count   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id  INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    timestamp  TEXT    NOT NULL,
    ip_address TEXT,
    username   TEXT,
    event_type TEXT    NOT NULL,
    method     TEXT,
    raw_line   TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    upload_id          INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
    timestamp          TEXT    NOT NULL,
    ip_address         TEXT,
    username           TEXT,
    rule_name          TEXT    NOT NULL,
    severity           TEXT    NOT NULL CHECK (severity IN ('LOW','MEDIUM','HIGH')),
    reason             TEXT    NOT NULL,
    recommended_action TEXT    NOT NULL,
    mitre_technique    TEXT,
    status             TEXT    NOT NULL DEFAULT 'Open'
                       CHECK (status IN ('Open','Investigating','Resolved')),
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id   INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    analyst    TEXT    NOT NULL,
    note       TEXT    NOT NULL,
    created_at TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_type  ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_ip    ON events(ip_address);
CREATE INDEX IF NOT EXISTS idx_alerts_sev   ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_stat  ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_notes_alert  ON notes(alert_id);
"""


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def get_db():
    """Open a connection, commit on success, roll back on error, always close."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create all tables if they do not exist yet."""
    with get_db() as conn:
        conn.executescript(SCHEMA)


# --------------------------------------------------------------------------- #
# Writing data
# --------------------------------------------------------------------------- #
def save_analysis(filename, total_lines, skipped_lines, events, alerts):
    """Store one uploaded log together with its events and alerts atomically.

    Returns (upload_id, alert_count).
    """
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO uploads (filename, uploaded_at, total_lines, parsed_events, "
            "skipped_lines, alert_count) VALUES (?, ?, ?, ?, ?, ?)",
            (filename, _now(), total_lines, len(events), skipped_lines, len(alerts)),
        )
        upload_id = cur.lastrowid

        conn.executemany(
            "INSERT INTO events (upload_id, timestamp, ip_address, username, event_type, "
            "method, raw_line) VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    upload_id,
                    e["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    e["ip"],
                    e["username"],
                    e["event_type"],
                    e.get("method"),
                    e.get("raw"),
                )
                for e in events
            ],
        )

        now = _now()
        conn.executemany(
            "INSERT INTO alerts (upload_id, timestamp, ip_address, username, rule_name, "
            "severity, reason, recommended_action, mitre_technique, status, created_at, "
            "updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?)",
            [
                (
                    upload_id,
                    a["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                    a["ip"],
                    a["username"],
                    a["rule_name"],
                    a["severity"],
                    a["reason"],
                    a["recommended_action"],
                    a.get("mitre"),
                    now,
                    now,
                )
                for a in alerts
            ],
        )
    return upload_id, len(alerts)


def update_alert_status(alert_id, status):
    """Change an incident's status. Returns True if a row was updated."""
    if status not in VALID_STATUSES:
        raise ValueError("Invalid status: %r" % status)
    with get_db() as conn:
        cur = conn.execute(
            "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
            (status, _now(), alert_id),
        )
        return cur.rowcount > 0


def add_note(alert_id, analyst, note):
    """Add an analyst investigation note. Returns True on success."""
    with get_db() as conn:
        exists = conn.execute("SELECT 1 FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not exists:
            return False
        conn.execute(
            "INSERT INTO notes (alert_id, analyst, note, created_at) VALUES (?, ?, ?, ?)",
            (alert_id, analyst, note, _now()),
        )
        conn.execute("UPDATE alerts SET updated_at = ? WHERE id = ?", (_now(), alert_id))
    return True


def delete_upload(upload_id):
    """Delete an upload and (through ON DELETE CASCADE) its events, alerts and notes."""
    with get_db() as conn:
        cur = conn.execute("DELETE FROM uploads WHERE id = ?", (upload_id,))
        return cur.rowcount > 0


def reset_all():
    """Remove every upload, event, alert and note."""
    with get_db() as conn:
        conn.execute("DELETE FROM notes")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM uploads")


# --------------------------------------------------------------------------- #
# Reading data
# --------------------------------------------------------------------------- #
def get_stats():
    """Numbers shown on the dashboard cards."""
    with get_db() as conn:
        one = lambda sql: conn.execute(sql).fetchone()[0]  # noqa: E731
        return {
            "total_events": one("SELECT COUNT(*) FROM events"),
            "failed_logins": one("SELECT COUNT(*) FROM events WHERE event_type = 'FAILED_LOGIN'"),
            "successful_logins": one("SELECT COUNT(*) FROM events WHERE event_type = 'SUCCESS_LOGIN'"),
            "suspicious_ips": one(
                "SELECT COUNT(DISTINCT ip_address) FROM alerts WHERE ip_address IS NOT NULL"
            ),
            "critical_alerts": one("SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH'"),
            "open_critical": one(
                "SELECT COUNT(*) FROM alerts WHERE severity = 'HIGH' AND status != 'Resolved'"
            ),
            "total_alerts": one("SELECT COUNT(*) FROM alerts"),
            "open_incidents": one("SELECT COUNT(*) FROM alerts WHERE status = 'Open'"),
            "investigating": one("SELECT COUNT(*) FROM alerts WHERE status = 'Investigating'"),
            "resolved": one("SELECT COUNT(*) FROM alerts WHERE status = 'Resolved'"),
            "uploads": one("SELECT COUNT(*) FROM uploads"),
        }


_SEVERITY_ORDER = "CASE severity WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END"


def get_alerts(severity=None, status=None, search=None, limit=None):
    """Return alerts, newest/most severe first, with optional filters."""
    sql = (
        "SELECT a.*, (SELECT COUNT(*) FROM notes n WHERE n.alert_id = a.id) AS note_count "
        "FROM alerts a WHERE 1=1"
    )
    params = []
    if severity in VALID_SEVERITIES:
        sql += " AND a.severity = ?"
        params.append(severity)
    if status in VALID_STATUSES:
        sql += " AND a.status = ?"
        params.append(status)
    if search:
        like = "%" + search.strip() + "%"
        sql += (
            " AND (a.ip_address LIKE ? OR a.username LIKE ? OR a.rule_name LIKE ? "
            "OR a.reason LIKE ?)"
        )
        params.extend([like, like, like, like])
    sql += " ORDER BY " + _SEVERITY_ORDER.replace("severity", "a.severity") + ", a.timestamp DESC"
    if limit:
        sql += " LIMIT ?"
        params.append(int(limit))
    with get_db() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def get_alert(alert_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT a.*, u.filename AS source_file FROM alerts a "
            "JOIN uploads u ON u.id = a.upload_id WHERE a.id = ?",
            (alert_id,),
        ).fetchone()
        return dict(row) if row else None


def get_notes(alert_id):
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM notes WHERE alert_id = ? ORDER BY id DESC", (alert_id,)
        ).fetchall()
        return [dict(r) for r in rows]


def get_related_events(alert, limit=50):
    """Raw log events from the same IP and upload - evidence for the analyst."""
    if not alert.get("ip_address"):
        return []
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM events WHERE upload_id = ? AND ip_address = ? "
            "ORDER BY timestamp DESC, id DESC LIMIT ?",
            (alert["upload_id"], alert["ip_address"], limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_uploads():
    with get_db() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM uploads ORDER BY id DESC").fetchall()]


def get_suspicious_ips(limit=8):
    """IPs that triggered alerts, with failed-login counts."""
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT a.ip_address AS ip,
                   COUNT(*) AS alert_count,
                   MAX(CASE a.severity WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 ELSE 1 END) AS sev_rank,
                   (SELECT COUNT(*) FROM events e
                     WHERE e.ip_address = a.ip_address AND e.event_type = 'FAILED_LOGIN') AS failed
            FROM alerts a
            WHERE a.ip_address IS NOT NULL
            GROUP BY a.ip_address
            ORDER BY sev_rank DESC, failed DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        rank = {3: "HIGH", 2: "MEDIUM", 1: "LOW"}
        return [
            {
                "ip": r["ip"],
                "alert_count": r["alert_count"],
                "failed": r["failed"],
                "severity": rank[r["sev_rank"]],
            }
            for r in rows
        ]


def get_chart_data():
    """Data for the three dashboard charts."""
    with get_db() as conn:
        timeline = conn.execute(
            """
            SELECT strftime('%Y-%m-%d %H:00', timestamp) AS bucket,
                   SUM(event_type = 'FAILED_LOGIN')  AS failed,
                   SUM(event_type = 'SUCCESS_LOGIN') AS success
            FROM events
            GROUP BY bucket ORDER BY bucket DESC LIMIT 48
            """
        ).fetchall()
        timeline = list(reversed(timeline))

        sev = {s: 0 for s in VALID_SEVERITIES}
        for r in conn.execute("SELECT severity, COUNT(*) c FROM alerts GROUP BY severity"):
            sev[r["severity"]] = r["c"]

        top_ips = conn.execute(
            """
            SELECT ip_address AS ip, COUNT(*) AS failed
            FROM events
            WHERE event_type = 'FAILED_LOGIN' AND ip_address IS NOT NULL
            GROUP BY ip_address ORDER BY failed DESC LIMIT 7
            """
        ).fetchall()

        status = {s: 0 for s in VALID_STATUSES}
        for r in conn.execute("SELECT status, COUNT(*) c FROM alerts GROUP BY status"):
            status[r["status"]] = r["c"]

    return {
        "timeline": {
            "labels": [t["bucket"] for t in timeline],
            "failed": [t["failed"] or 0 for t in timeline],
            "success": [t["success"] or 0 for t in timeline],
        },
        "severity": sev,
        "status": status,
        "top_ips": {
            "labels": [t["ip"] for t in top_ips],
            "values": [t["failed"] for t in top_ips],
        },
    }
