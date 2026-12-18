"""Send one dedicated heartbeat. Only persistent, confirmed episodes reach Telegram."""
from __future__ import annotations

import time

from ..notifications import send_named_heartbeat, send_telegram_message
from .incidents import KEY, _lock
from .settings import ENDPOINT, NAMESPACE


def health(state, policy, now, failed=False):
    age = now - state.get("minute_at", 0)
    marker = f"iq-{int(state.get('minute_at', 0))}"
    if failed or not state.get("minute") or not -5 <= age <= policy["minute_seconds"] * 2 + 40:
        return False, f"{marker} Collector fermo o dato al minuto mancante. Qualità sconosciuta."
    if now - state.get("detail_at", state["start"]) > 2 * policy["detail_seconds"] + 90:
        return False, f"{marker} Collector dei dettagli in ritardo. Qualità incompleta."
    if now - state.get("attempt_at", state["start"]) > 2 * policy["speed_seconds"] + 90:
        return False, f"{marker} Collector di velocità in ritardo. Capacità sconosciuta."
    if episode := state.get("episode"):
        check = episode["evidence"]
        duration = max(0, int(now - episode["since"]) // 60)
        if check["kind"] == "server":
            return False, f"{marker} Test di capacità indisponibile da {duration} min. {episode['cause']}."
        text = f"{marker} Degrado {check['kind']} {check['value']:g} {check['unit']} da {duration} min. "
        return False, text + episode["cause"]
    minute = state["minute"]
    learning = "riferimento pronto" if state.get("learned") else "apprendimento"
    status = "verifica in corso" if state.get("conditions") else "nessun degrado confermato"
    latency = f"{minute['tcp_ms']:g} ms" if minute["tcp_ms"] is not None else "n.d."
    return True, (f"{marker} {minute['reachable']}/3, TCP {latency}, {learning}, {status}. "
                  f"Test {state.get('attempt', {}).get('status', 'in attesa')}.")


def deliver_notice(db, config, now):
    if not config["internet_quality"]["telegram"]:
        return
    with _lock(config):
        state = db.get_state("decision", {}, namespace=NAMESPACE)
        notice = state.get("notice")
        if not notice or notice["retry"] > now:
            return
        notice["retry"] = now + 300
        db.set_state("decision", state, namespace=NAMESPACE)
    # Never hold a SQLite or state-machine lock across a vault or transport call.
    result = send_telegram_message(config, notice["message"], title="Qualità Internet · ThinkPad",
                                   event_key="internet:" + notice["id"], severity=notice["severity"])
    with _lock(config):
        state = db.get_state("decision", {}, namespace=NAMESPACE)
        if state.get("notice", {}).get("id") != notice["id"]:
            return
        if result.delivered or result.status == "suppressed":
            state.pop("notice")
            if episode := state.get("episode"):
                episode.update(notified=result.delivered, handled=True)
                state["cooldown"] = now + config["internet_quality"]["cooldown_seconds"]
        db.mark_alert_notification(KEY, result.status, result.error)
        db.set_state("decision", state, namespace=NAMESPACE)


def publish(db, config, failed):
    policy = config["internet_quality"]
    now = time.time()
    state = db.get_state("decision", {}, namespace=NAMESPACE)
    results = []
    if policy["kuma"]:
        healthy, message = health(state, policy, now, failed)
        ms = state.get("minute", {}).get("tcp_ms")
        results.append(send_named_heartbeat(config, ENDPOINT, healthy=healthy, message=message,
                                            ping_ms=round(ms) if ms is not None else None).__dict__)
    if not failed and state.get("notice"):
        deliver_notice(db, config, now)
    return results
