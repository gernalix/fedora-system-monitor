#!/bin/bash
set -euo pipefail
[[ $EUID -ne 0 ]] || { echo 'Run as the Fedora desktop user.' >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
UUID=fsm-desktop-notifications@gernalix.github.com
STATE=/var/lib/fedora-system-monitor
INBOX="$STATE/desktop-inbox"
[[ -d "$STATE" && ! -L "$STATE" && ! -L "$INBOX" ]] || exit 1
group=$(stat -c %G "$STATE")
[[ " $(id -Gn) " == *" $group "* ]] || exit 1
sudo -n install -d -o root -g "$group" -m 0770 "$INBOX"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
gnome-extensions pack --force --out-dir="$stage" "$ROOT/gnome/fsm-desktop-notifications"
gnome-extensions install --force "$stage/$UUID.shell-extension.zip"
if ! gnome-extensions enable "$UUID" 2>/dev/null; then
    # GNOME only discovers locally installed extensions when starting a session.
    /usr/bin/python3 - "$UUID" <<'PY'
import sys
from gi.repository import Gio
settings = Gio.Settings.new("org.gnome.shell")
uuid = sys.argv[1]
enabled = list(settings.get_strv("enabled-extensions"))
disabled = list(settings.get_strv("disabled-extensions"))
if uuid in disabled:
    settings.set_strv("disabled-extensions", [x for x in disabled if x != uuid])
if uuid not in enabled:
    settings.set_strv("enabled-extensions", enabled + [uuid])
Gio.Settings.sync()
PY
    printf '%s\n' 'Installed and enabled for next GNOME login; current Shell was not restarted.'
else
    gnome-extensions info "$UUID"
fi
