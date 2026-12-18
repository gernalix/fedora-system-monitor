"""Atomic, user-private, standalone report. No HTTP server or external assets."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
from pathlib import Path


def render(model):
    assets = Path(__file__).parent
    template = (assets / "calendar.html").read_text(encoding="utf-8")
    style = (assets / "theme.css").read_text(encoding="utf-8")
    program = (assets / "interface.js").read_text(encoding="utf-8")
    checksum = base64.b64encode(hashlib.sha256(program.encode()).digest()).decode()
    data = json.dumps(model, separators=(",", ":"), allow_nan=False)
    data = data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026")
    return (template.replace("{{SHA256}}", checksum).replace("{{STYLE}}", style)
            .replace("{{SCRIPT}}", program).replace("{{MODEL}}", data))


def publish(model):
    folder = Path.home() / ".cache" / "fedora-system-monitor" / "timer-calendar"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    stat = folder.stat()
    if folder.is_symlink() or stat.st_uid != os.getuid() or stat.st_mode & 0o077:
        raise RuntimeError("Il calendario richiede una cartella della cache privata.")
    path = folder / "calendario.html"
    page = render(model)
    out = tempfile.NamedTemporaryFile(dir=folder, mode="w", encoding="utf-8", delete=False)
    temp = Path(out.name)
    try:
        with out:
            out.write(page)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return path
