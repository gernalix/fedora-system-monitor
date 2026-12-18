"""Opt-in policy. Destinations are fixed and labelled, never user-provided URLs."""
from __future__ import annotations

import math


TARGETS = {"cloudflare": "1.1.1.1", "google": "8.8.8.8", "quad9": "9.9.9.9"}
# Public LibreSpeed backends. No telemetry, geolocation, server discovery or redirects.
SERVERS = {"frankfurt-105": "speed.fs-it.systems", "amsterdam-94": "amsspeed.sharktech.net"}
MIB = 1024**2
DAY = 86400
NAMESPACE = "internet_quality"
ENDPOINT = "internet_quality"
DEFAULTS = {
    "enabled": False,
    "minute_seconds": 60,
    "detail_seconds": 300,
    "speed_seconds": 3600,
    "diagnostic_seconds": 300,
    "ping_count": 30,
    "tcp_timeout_seconds": 1.5,
    "speed_timeout_seconds": 19,
    "monthly_gb": 72.0,
    "max_test_mib": 72,
    "busy_download_mbps": 5.0,
    "busy_upload_mbps": 2.0,
    "primary": "frankfurt-105",
    "secondary": "amsterdam-94",
    "baseline_days": 14,
    "min_samples": 24,
    "warning_drop_percent": 40,
    "critical_drop_percent": 70,
    "latency_factor": 2.0,
    "loss_percent": 5.0,
    "recovery_samples": 2,
    "confirm_samples": 2,
    "cooldown_seconds": 21600,
    "telegram": False,
    "kuma": False,
}


def enabled(config):
    return (config.get("internet_quality", {}).get("enabled", False)
            and config.get("collection", {}).get("internet_check_enabled", True))


def validate(config, errors):
    policy = config.get("internet_quality")
    if not isinstance(policy, dict):
        errors.append("internet_quality must be a table")
        return
    prefix = "internet_quality."
    for key in ("enabled", "telegram", "kuma"):
        if not isinstance(policy.get(key), bool):
            errors.append(prefix + key + " must be boolean")
    for key in ("primary", "secondary"):
        if not isinstance(policy.get(key), str) or policy[key] not in SERVERS:
            errors.append(prefix + key + " must be a supported LibreSpeed ID")
    if policy.get("primary") == policy.get("secondary"):
        errors.append(prefix + "servers must be independent")
    bounds = {
        "minute_seconds": (60, 300), "detail_seconds": (300, 1800),
        "speed_seconds": (3600, DAY), "diagnostic_seconds": (300, 3600),
        "ping_count": (20, 50), "tcp_timeout_seconds": (0.25, 3),
        "speed_timeout_seconds": (5, 22), "monthly_gb": (0, 1000),
        "max_test_mib": (8, 96), "busy_download_mbps": (0.1, 10000),
        "busy_upload_mbps": (0.1, 10000), "baseline_days": (3, 60),
        "min_samples": (12, 144), "warning_drop_percent": (10, 90),
        "critical_drop_percent": (20, 99), "latency_factor": (1.1, 10),
        "loss_percent": (1, 50), "confirm_samples": (2, 6),
        "recovery_samples": (2, 6), "cooldown_seconds": (300, 7 * DAY),
    }
    for key, (low, high) in bounds.items():
        value = policy.get(key)
        types = (int, float) if isinstance(DEFAULTS[key], float) else (int,)
        if type(value) not in types or not low <= value <= high or not math.isfinite(value):
            errors.append(f"{prefix}{key} outside {low}..{high}")
            return
    for key, step in (("minute_seconds", 60), ("detail_seconds", 300),
                      ("diagnostic_seconds", 300), ("speed_seconds", 300)):
        if policy[key] % step:
            errors.append(f"{prefix}{key} must be a multiple of {step}")
    if policy["speed_seconds"] % policy["detail_seconds"]:
        errors.append(prefix + "speed_seconds must align with detail_seconds")
    if policy["detail_seconds"] % policy["minute_seconds"]:
        errors.append(prefix + "detail_seconds must align with minute_seconds")
    if policy["warning_drop_percent"] >= policy["critical_drop_percent"]:
        errors.append(prefix + "warning drop must precede critical drop")
    if policy["min_samples"] > policy["baseline_days"] * DAY / policy["speed_seconds"]:
        errors.append(prefix + "min_samples cannot fit into the speed window")
    if math.ceil(policy["ping_count"] * policy["minute_seconds"] / policy["detail_seconds"]) > 10:
        errors.append(prefix + "ICMP train would exceed ten packets per target per tick")
    if policy["enabled"] and policy["kuma"] and policy["minute_seconds"] > 120:
        errors.append(prefix + "Kuma requires a sample at least every 120 seconds")
