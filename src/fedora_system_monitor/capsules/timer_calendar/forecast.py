"""Seven-day, local civil-time forecasts. Never edit or activate a unit."""
from __future__ import annotations

import math
import re
from datetime import datetime, timezone

from .host import read

HORIZON = 7 * 86400
MAX_RUNS = 65536
LABEL = re.compile(r"^\s*(Next elapse|Iteration #\d+|\(in UTC\)):\s+\w+ "
                   r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)\s*(\S*)")
INTERVALS = {"OnUnitInactive", "OnUnitActive"}


def parse_dates(text):
    """Prefer the extra UTC line even on a repeated hour in autumn."""
    dates = []
    for line in text.splitlines():
        if match := LABEL.match(line):
            kind, iso, zone = match.groups()
            civil = datetime.fromisoformat(iso)
            if kind == "(in UTC)" or zone == "UTC":
                civil = civil.replace(tzinfo=timezone.utc)
            if kind == "(in UTC)" and dates:
                dates[-1] = civil.timestamp()
            else:
                dates.append(civil.timestamp())
    if not dates and "never" not in text:
        raise ValueError("Espressione senza date interpretabili")
    return dates


def dates(rule, start, stop):
    """Ask the installed systemd to handle lists, offsets, weekdays, month ends and DST."""
    for limit in (16, 256, 2048, 10240):
        result = read("systemd-analyze", "--no-pager", "calendar", f"--base-time=@{start}",
                      f"--iterations={limit}", "--", rule, timeout=4)
        values = parse_dates(result)
        if len(values) < limit or values[-1] >= stop:
            return [x for x in values if start <= x < stop], False
    return values, True


def compress(values):
    """Compact consecutive equally spaced calendar times without assuming a 24-hour day."""
    spans = []
    for stamp in sorted(set(values)):
        if spans:
            last = spans[-1]
            step = stamp - last["first"]
            if last["count"] == 1:
                last.update(step=step, count=2)
                continue
            if step == last["count"] * last["step"]:
                last["count"] += 1
                continue
        spans.append(dict(first=stamp, step=0, count=1, mode="calendar"))
    return spans


def category(row):
    if row["state"] != "active":
        return "inactive"
    if row["calendars"] and row["relative"]:
        return "mixed"
    if row["calendars"]:
        return "variable" if row["delay"] or row["offset"] or (row["accuracy"] or 0) > 1 else "calendar"
    keys = {k for k, _ in row["relative"]}
    if "OnUnitInactive" in keys:
        return "after"
    if "OnUnitActive" in keys:
        return "relative"
    return "once" if keys else "unknown"


def project(row, now, table):
    """Each span has one authority: manager, civil-time rule or indicative cycle."""
    stop = now + HORIZON
    kind = category(row)
    notes, spans = [], []
    row.update(kind=kind, spans=spans, notes=notes)
    if kind == "inactive":
        return
    due = row["next"]
    if due and due < stop:
        # The manager has already included its random delay. Only accuracy remains.
        spans.append(dict(first=due, count=1, step=0, mode="manager"))
    if row["remains"] and row["serviceState"] == "active":
        notes.append("Il servizio resta attivo. Un nuovo avvio dipende dalla sua disattivazione.")
        return
    if row["sub"] == "elapsed":
        notes.append("Scatto già trascorso. Nessuna nuova partenza finché il timer non viene riarmato.")
        return
    if not due:
        notes.append("In esecuzione. Il prossimo scatto dipende dal servizio." if row["sub"] == "running"
                     else "Il gestore non indica la prossima partenza.")
    if row["accuracy"] is None or row["delay"] is None or row["offset"] is None:
        notes.append("Finestra non determinabile.")
        return
    if row["offset"]:
        notes.append("Lo scarto di calendario del gestore rende incerti gli scatti successivi.")
        return
    if row["defer"]:
        notes.append("Un giro ancora in corso può far saltare uno scatto di calendario.")
    intervals = [(k, v) for k, v in row["relative"] if k in INTERVALS]
    if len(intervals) > 1 or (intervals and row["calendars"]):
        notes.append("Più regole ricorrenti collegate. È affidabile solo il prossimo scatto.")
        return
    if row["calendars"]:
        upcoming = set()
        for rule in row["calendars"]:
            if rule not in table:
                try:
                    table[rule] = dates(rule, now, stop)
                except (ValueError, RuntimeError, OverflowError):
                    table[rule] = None
            answer = table[rule]
            if answer is None:
                notes.append("Regola non espandibile. Proiezione parziale.")
                continue
            stamps, limited = answer
            if limited:
                notes.append("Raggiunto il limite di proiezione della regola.")
            upcoming.update(t for t in stamps if due is None or t > due)
        spans.extend(compress(upcoming))
        if row["relative"]:
            notes.append("Le regole di avvio della sessione o del PC non si ripetono a intervalli fissi.")
        return
    if not intervals:
        return
    origin = due
    if not origin and row["sub"] == "running":
        origin = row["serviceSince"]
    if not origin or origin >= stop:
        return
    name, period = intervals[0]
    if not period or period <= 0:
        notes.append("Intervallo non determinabile.")
        return
    hist = row.get("history")
    after = name == "OnUnitInactive"
    if after and not hist and not row.get("lastDuration"):
        notes.append("Manca una durata misurata per stimare gli scatti dopo la fine del servizio.")
        return
    # Earliest and late trajectories are scenarios, not bounds on future durations.
    median = hist["p50"] if hist else row.get("lastDuration") or 0
    long = hist["p95"] if hist else median
    step = (period + median) if after else max(period, median)
    slow = (period + long) if after else max(period, long)
    slow += row["accuracy"] + row["delay"]
    if origin + step < now:
        notes.append("La durata osservata non permette di prevedere lo scatto ancora in attesa.")
        return
    count = max(0, math.ceil((stop - origin) / step) - 1)
    if count > MAX_RUNS:
        notes.append("Limite di proiezione raggiunto per un intervallo molto breve.")
    if count:
        spans.append(dict(first=origin + step, step=step, count=min(count, MAX_RUNS),
                          mode="estimate", origin=origin, early=period, late=slow))
    if not after and long > period:
        notes.append("Il servizio può durare più dell’intervallo. Lo stesso servizio non parte due volte.")
