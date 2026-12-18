"""Restart-safe incident decisions, separate from collection or transport failure."""
from __future__ import annotations

from pathlib import Path
import time

from ..command import exclusive_lock
from . import diagnosis, history
from .collect import DETAIL, MINUTE, SOURCE, SPEED, utc
from .settings import NAMESPACE

KEY = "internet.quality:host"
LABELS = {"outage": "Destinazioni raggiungibili", "partial": "Destinazioni TCP",
          "intermittent": "Interruzioni", "latency": "Latenza TCP", "dns": "Latenza DNS",
          "dns_failure": "Risoluzioni riuscite", "loss": "Perdita ICMP", "jitter": "Jitter",
          "server": "Test riusciti", "download": "Download", "upload": "Upload"}


def _lock(config):
    lock = Path(config["monitor"]["lock_path"])
    return exclusive_lock(lock.with_name(lock.name + ".internet-state"), timeout=2)


def _cadence(kind, policy):
    if kind in ("server", "download", "upload"):
        return policy["speed_seconds"]
    if kind in ("outage", "partial", "intermittent", "latency"):
        return policy["minute_seconds"]
    return policy["detail_seconds"]


def advance(conditions, check, now, policy):
    """Update just the observed metric. Absence and hysteresis never imply recovery."""
    kind = check["kind"]
    item = conditions.get(kind, {})
    step = _cadence(kind, policy)
    gap = now - item.get("last", now)
    if gap < 0 or gap > step * 1.65 + 30:
        if item.get("active"):
            item.update(bad=0, clear=0)
        else:
            item = {}
    if check["state"] == "bad":
        item.setdefault("since", now)
        item.update(bad=item.get("bad", 0) + 1, clear=0, last=now, evidence=check)
        required = policy["confirm_samples"]
        if kind in ("outage", "latency", "partial"):
            required = max(required, 3)
        if item["bad"] >= required and (kind != "outage" or now - item["since"] >= 175):
            item["active"] = True
        conditions[kind] = item
        return item["bad"] == 1
    if item.get("active"):
        item.update(last=now, bad=0, clear=item.get("clear", 0) + 1 if check["state"] == "clear" else 0)
        if item["clear"] >= policy["recovery_samples"]:
            del conditions[kind]
    else:
        conditions.pop(kind, None)
    return False


def _text(incident, duration, recovery=None):
    e = incident["evidence"]
    name = LABELS[e["kind"]]
    change = e["change_pct"]
    if change is not None:
        variation = f"{change:+.1f}%"
    elif e["usual"] == 0:
        variation = "variazione % non definita da zero"
    else:
        variation = "variazione % non disponibile"
    usual = f"{e['usual']:g} {e['unit']}" if e["usual"] is not None else "in apprendimento"
    prefix = incident["severity"].upper()
    if recovery:
        prefix = f"Rientro a {recovery['value']:g} {recovery['unit']}"
    return (f"{prefix} · {name} {e['value']:g} {e['unit']}, abituale {usual} ({variation}). "
            f"Durata {max(1, round(duration / 60))} min. {incident['cause']} "
            f"(confidenza {incident['confidence']}). {incident['action']}")


def _enqueue(state, episode, message, now, recovered=False):
    state["notice"] = {"id": f"{episode['id']}-{'end' if recovered else 'start'}",
                       "severity": "info" if recovered else episode["severity"],
                       "message": message, "at": now, "retry": now}


def _close(db, state, now, checks, *, changed=False):
    episode = state.pop("episode", None)
    state.pop("notice", None)
    if not episode:
        return
    duration = int(now - episode["since"])
    recovery = next((e for e in checks if e["kind"] == episode["evidence"]["kind"]), None)
    message = ("Cambio percorso, recupero non dimostrato" if changed else
               _text(episode, duration, recovery or {"value": 0, "unit": "condizioni attive"}))
    db.recover_alert(KEY, details={"duration_seconds": duration, "path_changed": changed,
                                   "end_observations": checks}, recovered_at=utc(now), message=message)
    if episode.get("notified") and not changed:
        _enqueue(state, episode, message, now, recovered=True)
    state["last_closed"] = {"at": now, "duration_seconds": duration, "reason": message}


def _evidence(state, active, policy, now):
    chosen = max(active, key=lambda x: (x["evidence"]["severity"] == "critical",
                                        x["evidence"]["kind"] == "outage", -x["since"]))
    minute = state["minute"]
    detail = state.get("detail", {}) if now - state.get("detail_at", 0) <= policy["detail_seconds"] * 2 else {}
    speed = state.get("speed", {}) if now - state.get("speed_at", 0) <= policy["speed_seconds"] * 2 else {}
    since = min(item["since"] for item in active)
    alternate = state.get("alternate", {})
    if alternate.get("at", 0) < since - 60:
        alternate = {}
    kinds = {item["evidence"]["kind"] for item in active}
    cause, confidence, action = diagnosis.infer(kinds, minute, detail, speed, alternate, policy)
    return {"since": since, "duration_seconds": int(now - since), "evidence": chosen["evidence"],
            "conditions": [item["evidence"] for item in active],
            "severity": chosen["evidence"]["severity"], "cause": cause, "confidence": confidence,
            "action": action, "path": minute["path"], "targets": minute["targets"],
            "gateway": minute["gateway"], "detail": detail, "speed": speed, "alternate": alternate}


def _reconcile(db, state, policy, checks, now, learned):
    active = [item for item in state["conditions"].values() if item.get("active")]
    if not active:
        if "episode" in state:
            _close(db, state, now, checks)
        return
    evidence = _evidence(state, active, policy, now)
    previous = state.get("episode", {})
    evidence["since"] = previous.get("since", evidence["since"])
    evidence["duration_seconds"] = int(now - evidence["since"])
    message = _text(evidence, evidence["duration_seconds"])
    # Preserve the initial evidence even as the leading symptom changes.
    evidence["initial"] = previous.get("initial", evidence["evidence"])
    alert_id, _ = db.open_alert_transition(
        KEY, category=NAMESPACE, name="internet.quality", source=SOURCE,
        severity=evidence["severity"], value=evidence["evidence"]["value"],
        unit=evidence["evidence"]["unit"], message=message, details=evidence,
        occurred_at=utc(now if previous else evidence["since"]))
    episode = state["episode"] = {**evidence, "id": alert_id, "notified": previous.get("notified", False),
                                  "handled": previous.get("handled", False)}
    if not previous:
        state.pop("notice", None)
    if (policy["telegram"] and learned and not episode["handled"] and not state.get("notice")
            and now >= state.get("cooldown", 0) and evidence["duration_seconds"] >= 300):
        _enqueue(state, episode, message, now)


def _diagnostic(db, state, policy, check, now):
    if now < state.get("next_check", 0):
        return
    if check["kind"] in ("partial", "latency") and not state["conditions"][check["kind"]].get("active"):
        return
    due = now + policy["diagnostic_seconds"]
    request = {"due": due, "until": due + 1200, "id": int(now), "kind": check["kind"],
               "path": state["path"]}
    db.set_state("diagnostic", request, namespace=NAMESPACE)
    state["next_check"] = now + max(1800, policy["diagnostic_seconds"] + 1200)


def _anchored(ref, state, policy):
    # Keep the pre-incident centre until a real recovery, even when the rolling
    # window catches up with the degraded period. Do not freeze healthy signals.
    result = {**ref, policy["primary"]: dict(ref[policy["primary"]])}
    for kind, item in state["conditions"].items():
        evidence = item["evidence"]
        if not evidence.get("usual"):
            continue
        group = result[policy["primary"]] if kind in ("download", "upload") else result
        key = {"latency": "tcp_ms", "dns": "dns_ms", "jitter": "jitter_ms"}.get(kind, kind)
        if key in group and isinstance(group[key], dict):
            group[key] = {**group[key], "ready": True, "median": evidence["usual"]}
    return result


def _process(db, config, samples, now):
    policy = config["internet_quality"]
    state = db.get_state("decision", {}, namespace=NAMESPACE)
    minute, detail, speed = (samples.get(name) for name in (MINUTE, DETAIL, SPEED))
    identity = (minute or detail)["path"]
    # A missing route is not a switch to an unrelated healthy profile.
    if identity.get("identified") and state.get("path") not in (None, identity["id"]):
        _close(db, state, now, [], changed=True)
        state = {"cooldown": state.get("cooldown", 0)}
    state.setdefault("path", identity["id"])
    state.setdefault("start", now)
    state.setdefault("conditions", {})
    if minute:
        state.update(minute=minute, minute_at=now)
        timeline = [(t, n) for t, n in state.get("timeline", []) if now - 1800 <= t < now]
        if timeline and now - timeline[-1][0] > policy["minute_seconds"] * 2.5:
            timeline.clear()
        timeline.append((now, minute["reachable"]))
        state["timeline"] = timeline
    if detail:
        state.update(detail=detail, detail_at=now)
    if speed:
        state.update(attempt=speed, attempt_at=now)
        if "payload" in speed:
            if speed["diagnostic"]:
                state["alternate"] = speed
            else:
                state.update(speed=speed, speed_at=now)
    if "minute" not in state:
        db.set_state("decision", state, namespace=NAMESPACE)
        return
    ref = history.baseline(db, now, {"id": state["path"]}, policy)
    ref = _anchored(ref, state, policy)
    learned = state["learned"] = ref["tcp_ms"]["ready"]
    state["baseline_samples"] = ref["tcp_ms"]["n"]
    checks = []
    if minute:
        checks.extend(diagnosis.short_checks(minute, ref, policy, state["timeline"]))
    if detail:
        checks.extend(diagnosis.detail_checks(detail, ref, policy))
        checks.extend(diagnosis.speed_checks(speed, ref, policy))
    for check in checks:
        first = advance(state["conditions"], check, now, policy)
        if check["state"] == "bad" and (first or state["conditions"][check["kind"]].get("active")):
            _diagnostic(db, state, policy, check, now)
    _reconcile(db, state, policy, checks, now, learned)
    db.set_state("decision", state, namespace=NAMESPACE)


def process(db, config, metrics, now=None):
    samples = {row["name"]: row["details"] for row in metrics if row.get("source") == SOURCE}
    if not (MINUTE in samples or DETAIL in samples):
        return
    now = time.time() if now is None else now
    with _lock(config):
        if MINUTE in samples:
            history.rollup(db, now)
        _process(db, config, samples, now)
        db.set_state("last:" + ("minute" if MINUTE in samples else "detail"), now, namespace=NAMESPACE)
