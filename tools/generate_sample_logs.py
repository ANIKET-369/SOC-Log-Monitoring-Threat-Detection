"""
generate_sample_logs.py - builds the SIMULATED Linux auth logs in sample_logs/.

Nothing here touches a network or attacks anything. It only writes text files.
All IP addresses come from the reserved documentation ranges (RFC 5737:
192.0.2.x, 198.51.100.x, 203.0.113.x) and private ranges, so they never belong
to real machines.

Run it from the project root:   python tools/generate_sample_logs.py
The output is deterministic (fixed random seed), so every run is identical.
"""

import os
import random
from datetime import datetime, timedelta

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sample_logs")
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
HOST = "web01"
rng = random.Random(42)


def stamp(dt):
    return "%s %2d %s" % (MONTHS[dt.month - 1], dt.day, dt.strftime("%H:%M:%S"))


def line(dt, proc, msg):
    return dt, "%s %s %s[%d]: %s" % (stamp(dt), HOST, proc, rng.randint(1000, 30000), msg)


def failed(dt, user, ip, valid=True):
    who = user if valid else "invalid user " + user
    return line(dt, "sshd", "Failed password for %s from %s port %d ssh2" % (who, ip, rng.randint(30000, 65000)))


def invalid(dt, user, ip):
    return line(dt, "sshd", "Invalid user %s from %s port %d" % (user, ip, rng.randint(30000, 65000)))


def accepted(dt, user, ip, method="password"):
    return line(dt, "sshd", "Accepted %s for %s from %s port %d ssh2" % (method, user, ip, rng.randint(30000, 65000)))


def noise(dt):
    choice = rng.choice([
        ("CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"),
        ("CRON", "pam_unix(cron:session): session closed for user root"),
        ("systemd-logind", "New session %d of user deploy." % rng.randint(1, 400)),
        ("sshd", "Received disconnect from 10.0.0.%d port %d:11: disconnected by user" % (rng.randint(5, 40), rng.randint(30000, 65000))),
    ])
    return line(dt, choice[0], choice[1])


def write(name, entries):
    entries.sort(key=lambda x: x[0])
    path = os.path.join(OUT_DIR, name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(text for _, text in entries) + "\n")
    print("wrote %-24s %3d lines" % (name, len(entries)))


def normal_day(day, entries):
    """Ordinary admin activity: a few key logins and the occasional typo."""
    users = [("alice", "10.0.0.12"), ("bob", "10.0.0.27"), ("deploy", "10.0.0.5")]
    for hour in (8, 9, 11, 13, 15, 17):
        user, ip = rng.choice(users)
        t = day.replace(hour=hour, minute=rng.randint(0, 59), second=rng.randint(0, 59))
        entries.append(accepted(t, user, ip, "publickey"))
        entries.append(noise(t + timedelta(seconds=rng.randint(5, 40))))
    # one harmless typo, then success
    t = day.replace(hour=10, minute=21, second=5)
    entries.append(failed(t, "alice", "10.0.0.12"))
    entries.append(accepted(t + timedelta(seconds=12), "alice", "10.0.0.12"))
    for _ in range(8):
        entries.append(noise(day.replace(hour=rng.randint(0, 23), minute=rng.randint(0, 59), second=rng.randint(0, 59))))


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    base = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=2)

    # ---- 1. Normal activity - should produce NO alerts ---------------------
    entries = []
    normal_day(base, entries)
    normal_day(base + timedelta(days=1), entries)
    write("auth_normal.log", entries)

    # ---- 2. Brute force scenarios -----------------------------------------
    entries = []
    normal_day(base, entries)
    day = base + timedelta(hours=2)

    # (a) Fast brute force against root/admin from one IP -> HIGH
    t = day.replace(hour=2, minute=14, second=9)
    for i in range(42):
        user = rng.choice(["root", "root", "admin", "ubuntu", "oracle", "test"])
        valid = user in ("root", "ubuntu")
        if not valid:
            entries.append(invalid(t, user, "203.0.113.45"))
        entries.append(failed(t, user, "203.0.113.45", valid))
        t += timedelta(seconds=rng.randint(2, 6))

    # (b) Password spraying: many usernames, a few tries each -> HIGH
    t = day.replace(hour=3, minute=40, second=0)
    for user in ["admin", "guest", "postgres", "mysql", "git", "jenkins", "tomcat", "pi", "ftpuser", "support"]:
        for _ in range(2):
            entries.append(invalid(t, user, "192.0.2.77"))
            entries.append(failed(t, user, "192.0.2.77", False))
            t += timedelta(seconds=rng.randint(8, 20))

    # (c) Slow guessing of ONE account -> repeated failed logins (MEDIUM)
    t = day.replace(hour=5, minute=2, second=30)
    for _ in range(6):
        entries.append(failed(t, "admin", "198.51.100.23", False))
        t += timedelta(seconds=rng.randint(60, 100))

    # (d) Just 3 failures -> LOW
    t = day.replace(hour=7, minute=45, second=10)
    for _ in range(3):
        entries.append(failed(t, "bob", "198.51.100.88"))
        t += timedelta(seconds=rng.randint(20, 45))
    write("auth_bruteforce.log", entries)
    brute_entries = list(entries)

    # ---- 3. Compromise scenarios: success after failures -------------------
    entries = []
    normal_day(base + timedelta(days=1), entries)
    day = base + timedelta(days=1, hours=1)

    # (a) 12 failures on 'admin' then SUCCESS -> brute force (HIGH) + success (HIGH)
    t = day.replace(hour=1, minute=30, second=0)
    for _ in range(12):
        entries.append(failed(t, "admin", "203.0.113.99"))
        t += timedelta(seconds=rng.randint(3, 9))
    entries.append(accepted(t + timedelta(seconds=7), "admin", "203.0.113.99"))
    entries.append(line(t + timedelta(seconds=40), "sshd", "pam_unix(sshd:session): session opened for user admin(uid=1001) by (uid=0)"))

    # (b) 4 failures on 'bob' then success -> MEDIUM
    t = day.replace(hour=4, minute=12, second=0)
    for _ in range(4):
        entries.append(failed(t, "bob", "198.51.100.200"))
        t += timedelta(seconds=rng.randint(15, 30))
    entries.append(accepted(t + timedelta(seconds=20), "bob", "198.51.100.200"))

    # (c) 2 failures then success from the office -> NO alert (normal typo)
    t = day.replace(hour=9, minute=5, second=0)
    for _ in range(2):
        entries.append(failed(t, "deploy", "10.0.0.5"))
        t += timedelta(seconds=10)
    entries.append(accepted(t + timedelta(seconds=8), "deploy", "10.0.0.5", "publickey"))
    write("auth_compromise.log", entries)
    compromise_entries = list(entries)

    # ---- 4. Everything together (best demo file) ---------------------------
    write("auth_full_demo.log", brute_entries + compromise_entries)


if __name__ == "__main__":
    main()
