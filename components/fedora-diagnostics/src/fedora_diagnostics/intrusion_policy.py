"""Offline classification of caller-supplied GNOME authentication events.

Pure policy extracted from Fedora Diagnostics 389bfed. No journal access,
session query, enforcement or executable entry point. Source field checks
alone do not attest the origin of evidence supplied by a caller.
"""
from collections import deque


FAILURE_PREFIX = "pam_unix(gdm-password:auth): authentication failure"


def trusted(entry):
    return (entry.get("_EXE") == "/usr/libexec/gdm-session-worker"
            and entry.get("_SYSTEMD_UNIT") == "gdm.service"
            and str(entry.get("_UID")) == "0"
            and entry.get("SYSLOG_IDENTIFIER") == "gdm-password]")


class Policy:
    def __init__(self, threshold=3, window=120):
        self.threshold, self.window = threshold, window
        self.times = deque()
        self.fired = False

    def reset(self):
        self.times.clear()
        self.fired = False

    def evaluate(self, entry, now, locked):
        if not locked:
            self.reset()
            return "ignored"
        if not trusted(entry):
            return "ignored"
        msg = entry.get("MESSAGE", "")
        if not isinstance(msg, str):
            return "ignored"
        if "res=success" in msg:
            self.reset()
            return "ignored"
        if not msg.startswith(FAILURE_PREFIX):
            return "ignored"
        while self.times and now - self.times[0] > self.window:
            self.times.popleft()
        self.times.append(now)
        if len(self.times) >= self.threshold and not self.fired:
            self.fired = True
            return "trigger"
        return "counted"
