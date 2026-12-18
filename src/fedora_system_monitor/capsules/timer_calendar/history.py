"""Bounded journal samples. Only service types, invocation metadata and dates."""
from __future__ import annotations

import json
import math
import os
import re
import statistics
from collections import defaultdict

from ..collectors.unit_resources import FAILED, STARTED, journal_identity
from .host import SCOPES, UNIT, read

STARTING = "7d4958e842da4a758f6c1cdc7b36dcc5"
JOB_FAILED = "be02cf6855d2428ba40df7e9d022f03d"
DEACTIVATED = "7ad2d189f7e94e70a38c781354912448"
FIELDS = ("MESSAGE_ID,UNIT,USER_UNIT,_PID,_UID,_SYSTEMD_USER_UNIT,"
          "INVOCATION_ID,USER_INVOCATION_ID,_BOOT_ID")
SHORT = 90 * 60
MEDIUM = 26 * 3600
LONG = 7 * 86400
CAP = 18000
SAMPLES = 128


def pairs(lines, scope, types, uid):
    """Do not match by display label, by proximity, or across managers and boots."""
    records = defaultdict(dict)
    prefix = f"user:{uid}:" if scope == "user" else "system:"
    for line in lines:
        item = json.loads(line)
        identity = journal_identity(item)
        if not identity or not identity.startswith(prefix):
            continue
        name = identity.removeprefix(prefix)
        inv = item.get("USER_INVOCATION_ID" if scope == "user" else "INVOCATION_ID")
        if name not in types or not isinstance(inv, str) or not re.fullmatch("[0-9a-f]{32}", inv):
            continue
        boot = item.get("_BOOT_ID")
        if not boot or not isinstance(boot, str):
            continue
        key = (name, boot, inv)
        stamp = int(item["__REALTIME_TIMESTAMP"]) / 1e6
        mono = int(item["__MONOTONIC_TIMESTAMP"]) / 1e6
        records[key][item["MESSAGE_ID"]] = stamp, mono

    result = defaultdict(list)
    for (name, _, _), times in records.items():
        # A oneshot start job completes after ExecStartPost. For simple/exec,
        # "Started" means launch; the deactivation marks completion.
        oneshot = types[name] == "oneshot"
        start = times.get(STARTING) if oneshot else times.get(STARTING, times.get(STARTED))
        success = times.get(STARTED if oneshot else DEACTIVATED)
        fail = times.get(JOB_FAILED, times.get(FAILED))
        end = fail or success
        if start is None or end is None or not 0 < end[1] - start[1] <= LONG:
            continue
        result[name].append((start[0], end[1] - start[1], bool(fail)))
    return result


def query(scope, types, start, end, notes):
    field = "USER_UNIT" if scope == "user" else "UNIT"
    uid = os.getuid()
    matches = [f"{field}={name}" for name in sorted(types)]
    matches += ["_COMM=systemd", *(f"MESSAGE_ID={k}" for k in
                                  (STARTING, STARTED, JOB_FAILED, DEACTIVATED, FAILED))]
    matches += [f"_UID={uid}", "_SYSTEMD_USER_UNIT=init.scope"] if scope == "user" else ["_PID=1"]
    raw = read("journalctl", "--no-pager", "-q", "--reverse", f"--lines={CAP + 1}",
               f"--since=@{start}", f"--until=@{end}", "-o", "json", f"--output-fields={FIELDS}",
               *matches, timeout=12)
    lines = raw.splitlines()
    if len(lines) > CAP:
        notes.append(f"{SCOPES[scope]} · storico limitato alle ultime {CAP} righe per lettura.")
    return pairs(lines[:CAP], scope, types, uid)


def stats(samples):
    ordered = sorted(samples, reverse=True)[:SAMPLES]
    if not ordered:
        return None
    good = [length for _, length, failed in ordered if not failed]
    data = sorted(good or [d for _, d, _ in ordered])
    # Round up tiny positive values. Zero would incorrectly hide short tasks.
    rounded = lambda v: max(.001, round(v, 3))
    return dict(count=len(ordered), success=len(good), first=int(ordered[-1][0]), last=int(ordered[0][0]),
                p50=rounded(statistics.median(data)), p95=rounded(data[math.ceil(.95 * len(data)) - 1]),
                maximum=rounded(max(data)))


def measure(rows, scope, now, notes):
    active = [r for r in rows if r["scope"] == scope and r["state"] == "active"]
    types = {r["target"]: r["serviceType"] for r in active if r["target"].endswith(".service")
             and UNIT.fullmatch(r["target"]) and r["serviceType"] and not r["remains"]}
    recent = {}
    if types:
        try:
            recent = query(scope, types, now - SHORT, now, notes)
            # Extend rare services only. Re-read the full interval to keep pairs
            # that straddle the lower bound of the first sample.
            for minimum, period in ((8, MEDIUM), (3, LONG)):
                sparse = {name: kind for name, kind in types.items() if len(recent.get(name, [])) < minimum}
                if sparse:
                    recent.update(query(scope, sparse, now - period, now, notes))
            if not recent:
                notes.append(f"{SCOPES[scope]} · nessuna durata completa leggibile nel journal.")
        except (RuntimeError, ValueError, KeyError, TypeError):
            notes.append(f"{SCOPES[scope]} · storico del journal incompleto.")
    for row in active:
        row["history"] = stats(recent.get(row["target"], []))
