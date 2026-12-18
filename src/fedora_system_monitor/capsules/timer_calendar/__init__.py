"""Read-only, on-demand timer report for the current desktop user."""
from __future__ import annotations

import json
import subprocess
import time

from .forecast import HORIZON, project
from .history import measure
from .host import SCOPES, inventory


def snapshot():
    now = int(time.time())
    rows, notes, table = [], [], {}
    for scope, label in SCOPES.items():
        try:
            rows.extend(inventory(scope, notes))
        except (RuntimeError, ValueError, KeyError, TypeError):
            notes.append(f"{label} · gestore non disponibile. Inventario incompleto.")
    if not rows:
        raise RuntimeError("Nessun gestore systemd disponibile per il calendario.")
    for scope in SCOPES:
        measure(rows, scope, now, notes)
    for row in rows:
        project(row, now, table)
    return dict(now=now, stop=now + HORIZON, rows=rows, notes=notes)


def execute(*, as_json=False, launch=False):
    if as_json and launch:
        raise ValueError("Scegliere una sola opzione tra --json e --open")
    model = snapshot()
    if as_json:
        print(json.dumps(model, separators=(",", ":"), allow_nan=False))
        return 0
    from .web import publish
    path = publish(model)
    if launch:
        return subprocess.run(["/usr/bin/gio", "open", path.as_uri()], check=False).returncode
    print(path)
    return 0
