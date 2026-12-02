"""Resolve Chromium child IDs only inside the native host's owning browser."""
from pathlib import Path
import os
import re

BROWSERS = {'/opt/google/chrome/chrome', '/usr/lib64/chromium-browser/chromium-browser'}
CHILD_ID = re.compile(rb'(?:^|[\x00 ])--renderer-client-id=([1-9][0-9]{0,9})(?=[\x00 ]|$)')
RENDERER = re.compile(rb'(?:^|[\x00 ])--type=renderer(?=[\x00 ]|$)')


def process_stat(path):
    # /proc/PID/stat: ppid (4), starttime (22), RSS in pages (24).
    fields = (path / 'stat').read_bytes().rsplit(b') ', 1)[1].split()
    return int(fields[1]), int(fields[19]), int(fields[21])


def owning_browser(proc, parent):
    """Native messaging starts the host under Chrome (possibly through a launcher)."""
    while parent > 1:
        path = proc / str(parent)
        ancestor, started, _ = process_stat(path)
        if path.stat().st_uid != os.getuid() or ancestor == parent:
            break
        exe = os.readlink(path / 'exe')
        if exe in BROWSERS and b'--type=' not in (path / 'cmdline').read_bytes():
            return parent, started, exe
        parent = ancestor
    return None


def resolve_renderers(client_ids, *, proc=Path('/proc'), parent=None):
    """Report a snapshot. Ignore ambiguous IDs and renderers from other browsers."""
    found = {}
    if not client_ids:
        return found
    try:
        browser = owning_browser(proc, os.getppid() if parent is None else parent)
        if browser is None:
            return found
        root_pid, root_start, executable = browser
        for path in proc.iterdir():
            if not path.name.isdecimal():
                continue
            try:
                if path.stat().st_uid != os.getuid() or os.readlink(path / 'exe') != executable:
                    continue
                parent_pid, start, rss = process_stat(path)
                args = (path / 'cmdline').read_bytes()
                if not RENDERER.search(args):
                    continue
                match = CHILD_ID.search(args)
                if not match or (client := int(match[1])) not in client_ids:
                    continue
                while parent_pid > 1 and parent_pid != root_pid:
                    ancestor = proc / str(parent_pid)
                    if os.readlink(ancestor / 'exe') != executable:
                        break
                    parent_pid = process_stat(ancestor)[0]
                if parent_pid != root_pid or process_stat(path)[1] != start:
                    continue
                found[client] = None if client in found else {
                    'pid': int(path.name), 'start_ticks': start,
                    'rss_bytes': max(0, rss) * os.sysconf('SC_PAGE_SIZE')}
            except (OSError, ValueError, IndexError):
                continue
        if process_stat(proc / str(root_pid))[1] != root_start:
            return {}
    except (OSError, ValueError, IndexError):
        return {}
    return {client: row for client, row in found.items() if row is not None}
