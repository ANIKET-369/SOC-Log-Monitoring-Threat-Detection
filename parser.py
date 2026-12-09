"""
parser.py - Turns raw Linux authentication log text into structured events.

Supported formats (the two most common ones for /var/log/auth.log and
/var/log/secure):

    Classic syslog : Dec  8 02:14:09 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 51822 ssh2
    ISO 8601       : 2026-12-08T02:14:09+00:00 web01 sshd[2211]: Failed password for root from ...

Event types produced:

    FAILED_LOGIN   - "Failed password" / "Failed publickey" ...
    SUCCESS_LOGIN  - "Accepted password" / "Accepted publickey" ...
    INVALID_USER   - "Invalid user xyz from ..." (a probe for non-existent accounts)

Lines that are not login events (cron, systemd, pam session noise, ...) are
counted as "skipped" so the analyst can see how much of the file was understood.
"""

import ipaddress
import re
from datetime import datetime, timedelta

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# --- Line "envelopes": timestamp + host + process + message ---------------- #
SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
ISO_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# --- Message patterns ------------------------------------------------------ #
FAILED_RE = re.compile(
    r"^Failed (?P<method>[\w\-/]+) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+)(?: port \d+)?"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>[\w\-/]+) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+)(?: port \d+)?"
)
INVALID_RE = re.compile(
    r"^Invalid user (?P<user>\S*)\s+from (?P<ip>[0-9a-fA-F:.]+)"
)


def _valid_ip(value):
    """Return the IP string if it is a real IPv4/IPv6 address, else None."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _syslog_datetime(mon, day, clock, now):
    """Syslog has no year. Assume the current year, or last year if that is in the future."""
    month = MONTHS.get(mon)
    if not month:
        return None
    for year in (now.year, now.year - 1):
        try:
            candidate = datetime.strptime(
                "%d-%02d-%02d %s" % (year, month, int(day), clock), "%Y-%m-%d %H:%M:%S"
            )
        except ValueError:
            continue  # e.g. Feb 29 in a non-leap year
        if candidate <= now + timedelta(days=1):
            return candidate
    return None


def parse_line(line, now=None):
    """Parse one log line. Returns an event dict, or None if it is not a login event."""
    now = now or datetime.now()
    line = line.strip()
    if not line:
        return None

    match = SYSLOG_RE.match(line)
    timestamp = None
    if match:
        timestamp = _syslog_datetime(match["mon"], match["day"], match["time"], now)
    else:
        match = ISO_RE.match(line)
        if match:
            try:
                timestamp = datetime.strptime(match["iso"].replace("T", " "), "%Y-%m-%d %H:%M:%S")
            except ValueError:
                timestamp = None
    if not match or timestamp is None:
        return None

    msg = match["msg"]
    for regex, event_type in (
        (FAILED_RE, "FAILED_LOGIN"),
        (ACCEPTED_RE, "SUCCESS_LOGIN"),
        (INVALID_RE, "INVALID_USER"),
    ):
        m = regex.match(msg)
        if not m:
            continue
        ip = _valid_ip(m["ip"])
        if ip is None:
            return None
        return {
            "timestamp": timestamp,
            "ip": ip,
            "username": m["user"] or "(blank)",
            "event_type": event_type,
            "method": m.groupdict().get("method"),
            "raw": line[:500],
        }
    return None


def parse_log_text(text, now=None):
    """Parse a whole log file.

    Returns (events, total_lines, skipped_lines). Events are sorted by time.
    """
    now = now or datetime.now()
    events = []
    total = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        total += 1
        event = parse_line(raw, now)
        if event:
            events.append(event)
    events.sort(key=lambda e: e["timestamp"])
    return events, total, total - len(events)
