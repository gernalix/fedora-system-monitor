# Context Index

Fedora System Monitor can build a compact derived timeline that correlates the
host database with the current projection of the private ActivityWatch SQLite
archive at `~/.local/share/activity-watch-data/current`.

The canonical sources are not replaced or copied wholesale. The index keeps all
monitor events and alerts, a small incident-oriented metric subset, and bounded
ActivityWatch foreground/AFK/tab context. Raw web URLs are intentionally not
materialized.

## Layout

The default output directory is `~/.local/share/fedora-system-monitor/context`:

```text
metadata/
  sources.json
  last-sync.json
timeline/
  YYYY/MM/YYYY-MM-DD.jsonl
incidents/
  <incident-id>.json
summaries/
  YYYY-MM-DD.json
```

Each timeline row has a deterministic `record_id`, UTC timestamp, source,
kind, category, name, severity, device identity and bounded details. Re-running
an overlapping sync replaces that time slice instead of appending duplicates.

Incident bundles use schema
`fedora-system-monitor.incident-bundle.v1` and freeze the configured window
around any monitor event carrying `details.incident_id`. The default is 10
minutes before through 5 minutes after the incident.

## CLI

```bash
fedora-system-monitor context around "2026-09-19 22:59:29+02:00" --before-minutes 10 --after-minutes 5
fedora-system-monitor context incident gfx-20260919T205929...
fedora-system-monitor context latest --type graphics
fedora-system-monitor context sync --no-push
```

`context sync` normally resumes from `metadata/last-sync.json` with a small
overlap and caps catch-up at 48 hours. The system timer runs every 15 minutes.

## Storage and upgrades

The index stays on this host. The sync command has no Git transport.
`--no-push` remains accepted by existing units. A true `context.git_push`
setting is rejected. Keep any historical repository intact and separate.
Use an absolute input and a distinct output under the operator's private
storage. Never point either path at a checkout or a symbolic link. Set
directories to 0700 and files to 0600. The installed system service runs
under the operator account with network access disabled.

When upgrading, check `/etc/fedora-system-monitor/config.toml` before
activation. The installer preserves an existing config. Remove obsolete
context path overrides to inherit the local defaults or set them to the
paths above, expanded to absolute paths. Update the service sandbox too
if using custom locations. Check an existing scheduled receipt without
starting a collector or sending a notification.

The primary monitor database retains its system ownership and read group.
ActivityWatch applications and window titles can still appear in the private
timeline. Keep this tree, its sources and all backups outside Git. SQLite
does not provide encryption at rest by default.
