"""Evidence-based decisions. Missing measurements are never substituted with zero."""
from __future__ import annotations

from .budget import busy
from .history import usable


def observation(kind, value, unit, reference, bad, clear, *, critical=False, absolute=False):
    typical = reference.get("median") if reference.get("ready") else None
    return {"kind": kind, "value": value, "unit": unit, "usual": typical,
            "change_pct": round(100 * (value / typical - 1), 1) if typical else None,
            "severity": "critical" if critical else "warning",
            "state": "bad" if bad else "clear" if clear else "hold",
            "absolute": absolute, "n": reference.get("n", 0)}


def relative(kind, value, unit, ref, policy, *, lower=False):
    if value is None or not ref.get("ready") or not ref.get("median"):
        return None
    centre = ref["median"]
    if lower:
        critical = value < centre * (1 - policy["critical_drop_percent"] / 100)
        bad = value < centre * (1 - policy["warning_drop_percent"] / 100)
        clear = value >= centre * (1 - (policy["warning_drop_percent"] - 10) / 100)
    else:
        factor = policy["latency_factor"]
        floor = {"jitter": 12, "dns": 150, "latency": 0}.get(kind, 0)
        limit = max(floor, centre * factor, centre + 3 * ref.get("mad", 0))
        critical = value > 2 * limit
        bad, clear = value > limit, value <= max(floor * .75, centre * (1 + (factor - 1) * .5))
    trend = ref.get("trend", {})
    progressive = False
    if trend.get("adverse") and kind in ("latency", "download", "upload"):
        anchor = trend["reference"]
        progressive = value < .8 * anchor if lower else value > 1.3 * anchor
        if progressive and not bad:
            ref = {**ref, "median": anchor}
    result = observation(kind, value, unit, ref, bad or progressive, clear and not progressive, critical=critical)
    if progressive:
        result["trend"] = trend
    return result


def short_checks(sample, ref, policy, timeline):
    count = sample["reachable"]
    tcp_count = sum(t["tcp_ms"] is not None for t in sample["targets"].values())
    output = [observation("outage", count, "/3", {"median": 3, "ready": True},
                          count == 0, count >= 2, critical=True, absolute=True)]
    if count > 0:
        output.append(observation("partial", tcp_count, "/3 TCP", {"median": 3, "ready": True},
                                  tcp_count < 2, tcp_count == 3, absolute=True))
    if tcp_count >= 2 and sample["path"].get("identified"):
        # With two answers the average can hide one fast, one very slow path.
        # Require two affected peers before considering a shared delay.
        peers = sorted(t["tcp_ms"] for t in sample["targets"].values() if t["tcp_ms"] is not None)
        delay = relative("latency", sample["tcp_ms"], "ms", ref["tcp_ms"], policy)
        if delay and delay["state"] == "bad":
            second = relative("latency", peers[-2], "ms", ref["tcp_ms"], policy)
            if second["state"] != "bad":
                delay["state"] = "hold"
        output.append(delay)
    # Count distinct bad runs rather than treating one continuous outage as flapping.
    episodes = sum(v == 0 and (not i or timeline[i-1][1]) for i, (_, v) in enumerate(timeline))
    if len(timeline) >= 6:
        output.append(observation("intermittent", episodes, "episodi/30 min",
                                  {}, episodes >= 3, episodes == 0, absolute=True))
    return [v for v in output if v is not None]


def detail_checks(detail, ref, policy):
    output = []
    loss = detail["loss_pct"]
    if detail["sufficient"] and loss is not None:
        trains = [t for t in detail["targets"].values() if t and t["sent"] >= 20]
        limit = policy["loss_percent"]
        # One filtered destination doesn't mean a shared outage. If no host
        # responds at all but TCP is healthy, ICMP is not usable as loss evidence.
        if detail["responding"] >= 2:
            # A single silent ICMP destination cannot inflate the percentage or severity.
            responsive = [t for t in trains if t["received"]]
            if len(responsive) >= 2:
                affected = sum(100 * (t["sent"] - t["received"]) > limit * t["sent"] for t in responsive)
                measured = round(100 * (1 - sum(t["received"] for t in responsive) /
                                        sum(t["sent"] for t in responsive)), 3)
                output.append(observation("loss", measured, "%", ref["loss_pct"],
                                          measured > limit and affected >= 2, measured <= limit * .6,
                                          critical=measured >= 25 and affected >= 2, absolute=True))
            output.append(relative("jitter", detail["jitter_ms"], "ms", ref["jitter_ms"], policy))
    dns = [test["ok"] for test in detail["dns"] if test["ok"] is not None]
    if len(dns) == 2 and detail.get("tcp_ms") is not None:
        output.append(observation("dns_failure", sum(dns), "/2 DNS", {"ready": True, "median": 2},
                                  not any(dns), all(dns), absolute=True))
        if all(dns):
            output.append(relative("dns", detail["dns_ms"], "ms", ref["dns_ms"], policy))
    return [v for v in output if v is not None]


def speed_checks(speed, ref, policy):
    if not speed or "payload" not in speed or speed.get("interference"):
        return []
    status = speed["status"]
    if speed["diagnostic"]:
        return []  # Independent evidence, never a recovery for the primary.
    if status in ("different_route", "route_changed"):
        return []
    output = [observation("server", int(status == "ok"), "/1", {"median": 1, "ready": True},
                          status != "ok", status == "ok", absolute=True)]
    for direction in ("download", "upload"):
        if usable(speed, direction):
            result = relative(direction, speed[direction]["mbps"], "Mbps",
                              ref[speed["server"]][direction], policy, lower=True)
            if result:
                result["server"] = speed["server"]
                output.append(result)
    return output


def infer(kinds, minute, detail, speed, alternate, policy):
    """Report hypotheses and safe next actions, never a causal certainty from a VPN route."""
    radio = detail.get("radio", {})
    gw = detail.get("gateway") or minute.get("gateway")
    signal = radio.get("signal_dbm")
    local = bool(gw and (gw["received"] < .9 * gw["sent"] or (gw["ms"] or 0) > 25))
    path = minute["path"]
    rates = detail.get("rates", {}).get(path.get("interface"), {})
    if "outage" in kinds and minute.get("wifi_connected") is False and not path.get("interface"):
        return ("Wi-Fi disconnesso e nessun collegamento fisico rilevato", "alta",
                "Controlla l’associazione Wi-Fi e l’alimentazione del router.")
    if gw and gw["received"] == 0 and minute["reachable"] >= 2:
        local = False  # A gateway can forward packets while ignoring ICMP.
    if local and signal is not None and signal < -70:
        return ("Segnale Wi-Fi debole e gateway instabile", "alta",
                "Avvicina il ThinkPad al router e ricontrolla il segnale.")
    if local:
        return ("Tratto locale o gateway instabile", "media",
                "Controlla alimentazione, interferenze e carico del router.")
    if "dns_failure" in kinds or "dns" in kinds:
        return ("Risoluzione DNS anomala con TCP disponibile", "alta",
                "Controlla lo stato del resolver di Fedora e della VPN.")
    if busy(policy, rates):
        return ("Possibile saturazione locale" + (" con flussi TCP attivi" if detail.get("sources") else ""),
                "media", "Controlla i trasferimenti sul ThinkPad e confronta dopo la loro conclusione.")
    if detail.get("overloaded"):
        return ("Pressione su CPU o memoria del ThinkPad", "media",
                "Controlla carico e processi locali prima di confrontare le velocità.")
    if kinds == {"server"}:
        if alternate.get("status") == "ok":
            return ("Server primario o suo percorso specifico", "alta",
                    "Verifica il servizio di test primario e confronta il controllo alternativo.")
        return ("Server di misura non disponibile o percorso lento", "bassa",
                "Verifica lo stato del server. I test incompleti non misurano la capacità.")
    if kinds & {"download", "upload"} and alternate.get("status") == "ok":
        for key in ("download", "upload"):
            if key in kinds and usable(speed, key) and usable(alternate, key):
                if alternate[key]["mbps"] > 1.7 * speed[key]["mbps"]:
                    return ("Possibile limite del server o del percorso primario", "media",
                            "Confronta le prossime misure dei due server.")
    if path.get("tunnel"):
        return ("Percorso Internet via " + ("ExpressVPN" if path["expressvpn"] == "connected" else "tunnel")
                + " o rete a monte, non separabili", "bassa",
                "Controlla lo stato VPN e confronta gli orari con altri utenti della rete condominiale.")
    if gw and gw["received"] and not local:
        return ("Degrado a monte del gateway, possibile congestione condivisa", "media",
                "Confronta le fasce orarie e verifica con il gestore della rete condominiale.")
    return ("Percorso non isolabile dai dati disponibili", "bassa",
            "Controlla gateway, VPN e risposte delle tre destinazioni.")
