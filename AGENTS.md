# Fedora System Monitor

## Purpose and boundaries
This repository implements a low-resource Fedora host monitor. It owns Python collectors, SQLite history and alerts, systemd units, native event hooks, configuration, and operator CLI. MegaVault owns canonical project identity and cross-project service inventory; Project Git/GitHub owns backlog; C3 is a frozen archive. The shared Telegram transport and Uptime Kuma are external services.

## Architecture and data
The CLI at `src/fedora_system_monitor/app.py` delegates to isolated collector and reporting modules under `src/fedora_system_monitor/capsules`. systemd timers schedule bounded collection; journal, udev, NetworkManager, and lifecycle hooks supply events. Data is stored in SQLite schema v8 with WAL, UTC and Europe/Copenhagen timestamps, and bounded retention. See `docs/ai/PROJECT.md`, `docs/ai/OPERATIONS.md`, and `docs/human/overview.md`.

## Source-only diagnostics component
For bounded fan, power, or archive analysis, read the
[separate diagnostics entry point](components/fedora-diagnostics/README.md).
Do not conflate its telemetry textfile with the SQLite monitor scrape or use
monitor installation to deploy it. Privileged donor subsystems are outside
this proposed source consolidation.

## Safe development
Run tests with `PYTHONPATH=src PYTHONWARNINGS=error python3 -m unittest discover -s tests -q`. Use temporary databases and mocked notification transports for automated source regression tests. Never expose or commit credentials, endpoint values, database files, backups, or logs.

In the authorized task scope, agents may independently verify the real Fedora runtime through bounded read-only reporting, service status, journal and existing collector receipts, non-mutating hardware checks, and self-tests that use isolated temporary state and do not deliver real alerts. No separate confirmation is required for these checks with existing access. Prefer existing scheduled observations when they suffice. Verify the actual command and flags rather than assuming a diagnostic command is read-only. See [runtime verification](docs/ai/OPERATIONS.md#safe-runtime-verification).

Do not invoke production collectors merely to test source changes: they can write monitoring data, alter alert state and deliver Telegram or Kuma updates. Live operations that change configuration, service state, production data, devices or notification endpoints require specific authorization for those effects. Keep synthetic alerts and test data out of production. `scripts/uninstall.sh --purge-data` is destructive and requires explicit authorization. SMART collection must remain out of minute cadence and must not wake standby rotational media.
