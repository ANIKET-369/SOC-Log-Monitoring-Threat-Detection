"""
detector.py - Rule-based threat detection.

Takes the parsed events from parser.py and applies three detection rules:

  1. Repeated Failed Logins      same IP + same username, many failures in a short time
  2. Possible Brute-Force Login  same IP, many failures (any usernames) in a short time
  3. Success After Failures      a successful login from an IP that just failed several times

All thresholds are in the CONFIG dictionary so they are easy to explain and tune.
"""

from collections import defaultdict
from datetime import timedelta

CONFIG = {
    # Rule 1 - repeated failures for the same user from the same IP
    "repeated_window_min": 10,
    "repeated_low": 3,        # 3-4 failures  -> LOW
    "repeated_medium": 5,     # 5+ failures   -> MEDIUM
    # Rule 2 - brute force from one IP (any usernames)
    "brute_window_min": 10,
    "brute_threshold": 10,    # 10+ failures  -> HIGH
    "spray_users": 5,         # 5+ different usernames = password spraying
    # Rule 3 - success after failures
    "success_lookback_min": 30,
    "success_medium": 3,      # 3-4 failures before success -> MEDIUM
    "success_high": 5,        # 5+ failures before success  -> HIGH
}

MITRE_BRUTE = "T1110 - Brute Force"
MITRE_VALID = "T1078 - Valid Accounts"


def _best_window(times, minutes):
    """Find the busiest time window.

    `times` must be sorted. Returns (count, start_index, end_index) of the
    window of length `minutes` that contains the most events.
    """
    span = timedelta(minutes=minutes)
    best = (0, 0, 0)
    left = 0
    for right in range(len(times)):
        while times[right] - times[left] > span:
            left += 1
        count = right - left + 1
        if count > best[0]:
            best = (count, left, right)
    return best


def _failures(events):
    return [e for e in events if e["event_type"] == "FAILED_LOGIN"]


def detect_brute_force(events):
    alerts = []
    by_ip = defaultdict(list)
    for e in _failures(events):
        by_ip[e["ip"]].append(e)

    for ip, items in by_ip.items():
        times = [e["timestamp"] for e in items]
        count, start, end = _best_window(times, CONFIG["brute_window_min"])
        if count < CONFIG["brute_threshold"]:
            continue
        window = items[start:end + 1]
        users = sorted({e["username"] for e in window})
        seconds = max(1, int((times[end] - times[start]).total_seconds()))
        spraying = len(users) >= CONFIG["spray_users"]

        shown = ", ".join(users[:5]) + (" ..." if len(users) > 5 else "")
        reason = (
            "%d failed logins from %s within %s (targeting %d account%s: %s)."
            % (count, ip, _fmt_duration(seconds), len(users), "" if len(users) == 1 else "s", shown)
        )
        if spraying:
            reason += " Many different usernames suggest password spraying."
        alerts.append({
            "timestamp": times[end],
            "ip": ip,
            "username": users[0] if len(users) == 1 else "multiple (%d)" % len(users),
            "rule_name": "Possible Brute-Force Login",
            "severity": "HIGH",
            "reason": reason,
            "recommended_action": (
                "Block %s at the firewall, confirm no login from it succeeded, enforce SSH "
                "key authentication, and deploy fail2ban / rate limiting." % ip
            ),
            "mitre": MITRE_BRUTE,
        })
    return alerts


def detect_repeated_failures(events, brute_ips=()):
    alerts = []
    groups = defaultdict(list)
    for e in _failures(events):
        groups[(e["ip"], e["username"])].append(e)

    for (ip, user), items in groups.items():
        if ip in brute_ips:
            continue  # already covered by the more serious brute-force alert
        times = [e["timestamp"] for e in items]
        count, start, end = _best_window(times, CONFIG["repeated_window_min"])
        if count < CONFIG["repeated_low"]:
            continue
        severity = "MEDIUM" if count >= CONFIG["repeated_medium"] else "LOW"
        seconds = max(1, int((times[end] - times[start]).total_seconds()))
        alerts.append({
            "timestamp": times[end],
            "ip": ip,
            "username": user,
            "rule_name": "Repeated Failed Logins",
            "severity": severity,
            "reason": "%d failed logins for user '%s' from %s within %s."
                      % (count, user, ip, _fmt_duration(seconds)),
            "recommended_action": (
                "Check with the user '%s' whether they mistyped their password. If not, "
                "monitor %s and consider a temporary account lockout." % (user, ip)
            ),
            "mitre": MITRE_BRUTE,
        })
    return alerts


def detect_success_after_failures(events):
    """The most dangerous pattern: the attacker may have guessed the password."""
    alerts = []
    lookback = timedelta(minutes=CONFIG["success_lookback_min"])
    fails_by_ip = defaultdict(list)
    for e in _failures(events):
        fails_by_ip[e["ip"]].append(e)

    for e in events:
        if e["event_type"] != "SUCCESS_LOGIN":
            continue
        prior = [
            f for f in fails_by_ip.get(e["ip"], [])
            if timedelta(0) <= e["timestamp"] - f["timestamp"] <= lookback
        ]
        count = len(prior)
        if count < CONFIG["success_medium"]:
            continue
        severity = "HIGH" if count >= CONFIG["success_high"] else "MEDIUM"
        same_user = sum(1 for f in prior if f["username"] == e["username"])
        reason = (
            "Successful login for '%s' from %s after %d failed attempts in the previous %d minutes"
            % (e["username"], e["ip"], count, CONFIG["success_lookback_min"])
        )
        reason += " (%d against this same account)." % same_user if same_user else "."
        if severity == "HIGH":
            reason += " The account may be compromised."
        alerts.append({
            "timestamp": e["timestamp"],
            "ip": e["ip"],
            "username": e["username"],
            "rule_name": "Successful Login After Multiple Failures",
            "severity": severity,
            "reason": reason,
            "recommended_action": (
                "Treat '%s' as potentially compromised: reset its password, terminate active "
                "sessions, review commands run since %s, and block %s."
                % (e["username"], e["timestamp"].strftime("%H:%M:%S"), e["ip"])
            ),
            "mitre": MITRE_VALID,
        })
    return alerts


def _fmt_duration(seconds):
    if seconds < 60:
        return "%d second%s" % (seconds, "" if seconds == 1 else "s")
    minutes, rem = divmod(seconds, 60)
    return "%d min %02d sec" % (minutes, rem)


def run_detection(events):
    """Run every rule and return the combined alert list (newest first within a rule)."""
    if not events:
        return []
    brute = detect_brute_force(events)
    brute_ips = {a["ip"] for a in brute}
    alerts = (
        brute
        + detect_repeated_failures(events, brute_ips)
        + detect_success_after_failures(events)
    )
    alerts.sort(key=lambda a: a["timestamp"])
    return alerts
