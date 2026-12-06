"""
Login Attempt Control System
- Tracks failed logins per username and per IP
- Locks out after MAX_FAILURES consecutive failures for LOCKOUT_SECONDS (15 min)
- Progressive delay between attempts before the lockout is reached
- Writes lockout events to an audit log
- Can replay a CSV of login events (e.g. Workora's "Download Login Events")
"""
import csv
import hashlib
import hmac
import logging
import os
import sys
import time
from dataclasses import dataclass

MAX_FAILURES = 5
LOCKOUT_SECONDS = 15 * 60
BASE_DELAY = 1          # seconds, doubles per failure: 1,2,4,8
AUDIT_LOG = "lockout_audit.log"

audit = logging.getLogger("audit")
audit.setLevel(logging.INFO)
if not audit.handlers:
    _h = logging.FileHandler(AUDIT_LOG)
    _h.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
    audit.addHandler(_h)


def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)


@dataclass
class Record:
    failures: int = 0
    last_fail: float = 0.0
    locked_until: float = 0.0


class LoginGuard:
    def __init__(self, users, clock=time.time):
        """users: {username: password}. clock is injectable so tests run instantly."""
        self.clock = clock
        self.salt = os.urandom(16)
        self.users = {u: hash_pw(p, self.salt) for u, p in users.items()}
        self.by_user, self.by_ip = {}, {}

    def _rec(self, store, key):
        return store.setdefault(key, Record())

    def _remaining_lock(self, now, *recs):
        return max(max(r.locked_until - now, 0) for r in recs)

    def attempt(self, username, password, ip):
        now = self.clock()
        ru, ri = self._rec(self.by_user, username), self._rec(self.by_ip, ip)

        # 1. Reject while locked (correct password does NOT bypass the lock)
        remaining = self._remaining_lock(now, ru, ri)
        if remaining > 0:
            audit.info(f"BLOCKED user={username} ip={ip} remaining={int(remaining)}s")
            return "LOCKED", int(remaining)

        # 2. Progressive delay after repeated failures
        delay = 0
        if ru.failures > 0:
            delay = BASE_DELAY * 2 ** (ru.failures - 1) - (now - ru.last_fail)
            if delay > 0:
                return "TOO_FAST", int(delay) + 1

        # 3. Verify credentials (constant-time compare)
        stored = self.users.get(username)
        ok = stored is not None and hmac.compare_digest(
            stored, hash_pw(password, self.salt))
        if ok:
            ru.failures = ri.failures = 0
            return "SUCCESS", 0

        for r in (ru, ri):
            r.failures += 1
            r.last_fail = now
            if r.failures >= MAX_FAILURES:
                r.locked_until = now + LOCKOUT_SECONDS
        if ru.failures >= MAX_FAILURES or ri.failures >= MAX_FAILURES:
            audit.info(f"LOCKOUT user={username} ip={ip} failures={ru.failures} "
                       f"duration={LOCKOUT_SECONDS}s")
            ru.failures = ri.failures = 0
            return "LOCKED", LOCKOUT_SECONDS
        return "FAILED", MAX_FAILURES - ru.failures


def replay_csv(path, guard):
    """Replay events. Auto-detects columns: timestamp, username, ip, status/result."""
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    cols = {c.lower(): c for c in rows[0]}
    pick = lambda *n: next(cols[x] for x in n if x in cols)
    ts, us = pick("timestamp", "time", "datetime"), pick("username", "user")
    ip, st = pick("ip", "ip_address", "source_ip"), pick("status", "result", "outcome")
    summary = {}
    for r in rows:
        failed = r[st].strip().lower() in ("fail", "failed", "failure", "0", "false")
        key = r[us]
        rec = guard._rec(guard.by_user, key)
        now = guard.clock()
        if rec.locked_until > now:
            summary[key] = summary.get(key, 0) + 1
            continue
        if failed:
            rec.failures += 1
            if rec.failures >= MAX_FAILURES:
                rec.locked_until = now + LOCKOUT_SECONDS
                audit.info(f"LOCKOUT user={key} ip={r[ip]} (replay)")
                print(f"LOCKOUT  {key:<12} ip={r[ip]} at {r[ts]}")
                rec.failures = 0
        else:
            rec.failures = 0
    return summary


if __name__ == "__main__":
    if len(sys.argv) == 2:
        g = LoginGuard({})
        replay_csv(sys.argv[1], g)
    else:
        print("Usage: python login_guard.py <login_events.csv>   |   python test_bruteforce.py")
