#!/usr/bin/python3 -IBS
"""Only manage two user launchers. No changes to systemd or the monitor runtime."""
import argparse
import os
from pathlib import Path
import re
import sys


def manage(action, home, source):
    link = home / ".local/bin/fsm-timer-calendar"
    desktop = home / ".local/share/applications/fsm-timer-calendar.desktop"
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", str(link)):
        raise ValueError("Percorso della home non adatto alla voce desktop")
    data = f"""[Desktop Entry]
Type=Application
Name=Calendario timer Fedora
Comment=Orari e incroci tra i timer di sistema e utente nei prossimi sette giorni
Exec={link} --open
TryExec={link}
Icon=org.gnome.Calendar
Terminal=false
StartupNotify=false
Categories=System;Monitor;
Keywords=systemd;timer;Fedora;calendario;
""".encode()
    linked = link.is_symlink() and link.readlink() == source
    installed = desktop.is_file() and not desktop.is_symlink() and desktop.read_bytes() == data
    if ((os.path.lexists(link) and not linked) or (os.path.lexists(desktop) and not installed)):
        raise ValueError("Voce preesistente o modificata. Nessuna sovrascrittura.")
    if action == "remove":
        if installed:
            desktop.unlink()
        if linked:
            link.unlink()
        return 0
    if not source.is_file() or not os.access(source, os.X_OK):
        raise ValueError("Comando del calendario non eseguibile")
    if action == "status":
        return 0 if linked and installed else 1
    link.parent.mkdir(parents=True, exist_ok=True)
    desktop.parent.mkdir(parents=True, exist_ok=True)
    if not linked:
        link.symlink_to(source)
    try:
        if not installed:
            with desktop.open("xb") as f:
                f.write(data)
    except OSError:
        if not linked and link.is_symlink() and link.readlink() == source:
            link.unlink()
        raise
    print(desktop)
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "status", "remove"))
    args = parser.parse_args()
    if os.getuid() == 0:
        sys.exit("Eseguire come utente desktop senza sudo.")
    os.umask(0o077)
    try:
        sys.exit(manage(args.action, Path.home(), Path(__file__).resolve().with_name("fsm-timer-calendar")))
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
