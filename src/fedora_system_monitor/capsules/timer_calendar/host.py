"""Read the current user's manager and PID 1 without loading disabled timers."""
from __future__ import annotations

import json
import os
import re
import subprocess
from collections import defaultdict

SCOPES = {"system": "Sistema", "user": "Utente"}
UNIT = re.compile(r"[a-zA-Z0-9._:@\\-]{1,255}")
TIMER_KEYS = ("ActiveState,SubState,Unit,TimersCalendar,TimersMonotonic,Persistent,"
              "AccuracyUSec,RandomizedDelayUSec,RandomizedOffsetUSec,FixedRandomDelay,"
              "DeferReactivation,UnitFileState,LastTriggerUSec,NextElapseUSecRealtime")
SERVICE_KEYS = ("Type,ActiveState,SubState,Result,InactiveExitTimestamp,RemainAfterExit,"
                "InactiveExitTimestampMonotonic,InactiveEnterTimestampMonotonic")
UNITS = {"y": 31557600, "month": 2629800, "w": 604800, "d": 86400, "h": 3600,
         "min": 60, "s": 1, "ms": .001, "us": .000001, "µs": .000001}
SPAN = re.compile(r"(\d+(?:\.\d+)?)(month|min|ms|us|µs|[ywdhs])")


def read(*argv: str, timeout: int = 8) -> str:
    """Fixed local tools. Keep their diagnostics and inherited secrets out of the report."""
    env = {k: os.environ[k] for k in ("HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "TZ")
           if k in os.environ}
    env.update(LC_ALL="C.UTF-8", SYSTEMD_COLORS="0", PATH="/usr/bin:/bin")
    try:
        return subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              stdin=subprocess.DEVNULL, env=env, encoding="utf-8", timeout=timeout).stdout
    except (OSError, UnicodeError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Lettura incompleta con {argv[0]}") from exc


def seconds(value: str) -> float | None:
    if value == "0":
        return 0
    tokens = value.split()
    if not tokens or any(not SPAN.fullmatch(token) for token in tokens):
        return None
    return round(sum(float(n) * UNITS[unit] for n, unit in SPAN.findall(value)), 6)


def micros(value) -> float | None:
    if isinstance(value, int) and 0 < value < 2**63 - 1:
        return round(value / 1e6, 6)
    return None


def timestamp(value: str) -> float | None:
    if re.fullmatch(r"@[0-9]{1,11}(?:\.\d+)?", value):
        stamp = float(value[1:])
        if stamp > 0:
            return stamp
    return None


def last_duration(service):
    if service.get("ActiveState") not in {"inactive", "failed"}:
        return None
    try:
        start = int(service["InactiveExitTimestampMonotonic"])
        end = int(service["InactiveEnterTimestampMonotonic"])
    except (ValueError, KeyError):
        return None
    # Include post-start commands. ExecMainExitTimestamp ends too early for these.
    return micros(end - start) if 0 < start < end < 2**63 else None


def show(command, names, keys):
    # systemctl emits one line per trigger, including multiple triggers of the same kind.
    ordered = sorted(n for n in names if UNIT.fullmatch(n))
    result = {}
    for i in range(0, len(ordered), 64):
        output = read(*command, "show", "--timestamp=unix", "--property=Id," + keys, "--",
                      *ordered[i:i + 64])
        for block in output.strip().split("\n\n"):
            props = defaultdict(list)
            for line in block.splitlines():
                key, sep, value = line.partition("=")
                if sep:
                    props[key].append(value)
            if "Id" in props:
                result[props["Id"][0]] = {k: "\n".join(v) for k, v in props.items()}
    return result


def rules(props):
    calendars = re.findall(r"\{ OnCalendar=(.+?) ; next_elapse=", props.get("TimersCalendar", ""))
    relative = re.findall(r"\{ (On\w+?)USec=([^;]+?) ; next_elapse=",
                          props.get("TimersMonotonic", ""))
    return list(dict.fromkeys(calendars)), [[k, seconds(v)] for k, v in relative]


def inventory(scope, notes):
    command = ["systemctl", "--" + scope, "--no-pager"]
    # "next" combines both clocks. NextElapseUSecRealtime alone misses monotonic timers.
    schedule = {x["unit"]: x for x in json.loads(read(*command, "list-timers", "--all", "-o", "json"))}
    try:
        files = {f["unit_file"]: f["state"] for f in json.loads(
            read(*command, "list-unit-files", "--type=timer", "-o", "json", "*.timer"))}
    except (RuntimeError, ValueError, KeyError):
        files = {}
        notes.append(f"{SCOPES[scope]} · elenco dei file non disponibile.")
    try:
        loaded = {u["unit"]: u["active"] for u in json.loads(
            read(*command, "list-units", "--type=timer", "--all", "-o", "json"))}
    except (RuntimeError, ValueError, KeyError):
        loaded = {}
        notes.append(f"{SCOPES[scope]} · stato delle unità caricate incompleto.")
    names = schedule.keys() | loaded.keys()
    try:
        props = show(command, names, TIMER_KEYS)
    except RuntimeError:
        props = {}
        notes.append(f"{SCOPES[scope]} · mancano le regole dei timer.")
    targets = {name: props.get(name, {}).get("Unit") or schedule.get(name, {}).get("activates") or ""
               for name in names}
    try:
        services = show(command, {t for t in targets.values() if t.endswith(".service")}, SERVICE_KEYS)
    except RuntimeError:
        services = {}
        notes.append(f"{SCOPES[scope]} · tipo dei servizi non disponibile.")
    rows = []
    for name in sorted(names | files.keys()):
        item = schedule.get(name, {})
        propset = props.get(name, {})
        target = targets.get(name, "")
        service = services.get(target, {})
        state = propset.get("ActiveState", loaded.get(name, "unknown" if name in schedule else "unloaded"))
        calendars, relative = rules(propset)
        rows.append(dict(
            scope=scope, name=name, target=target, state=state, sub=propset.get("SubState"),
            file=files.get(name, propset.get("UnitFileState", "transient")),
            next=micros(item.get("next")) if state == "active" else None,
            last=micros(item.get("last")) or timestamp(propset.get("LastTriggerUSec", "")),
            calendars=calendars, relative=relative, accuracy=seconds(propset.get("AccuracyUSec", "")),
            delay=seconds(propset.get("RandomizedDelayUSec", "")),
            offset=seconds(propset.get("RandomizedOffsetUSec", "0")),
            fixedDelay=propset.get("FixedRandomDelay") == "yes",
            persistent=propset.get("Persistent") == "yes",
            defer=propset.get("DeferReactivation") == "yes",
            serviceType=service.get("Type"), serviceState=service.get("ActiveState"),
            serviceSince=timestamp(service.get("InactiveExitTimestamp", "")),
            remains=service.get("RemainAfterExit") == "yes", result=service.get("Result"),
            lastDuration=last_duration(service),
        ))
    return rows
