META.schema_version=8
META.engine=SQLite
META.path=/var/lib/fedora-system-monitor/monitor.sqlite3
DB.pragma=journal_mode WAL
DB.pragma=foreign_keys ON
DB.pragma=busy_timeout 10000ms
DB.timestamps=timestamp_utc and timestamp_local Europe/Copenhagen
TABLE.periodic_metrics=Numeric samples with category,name,value,unit,severity,source,device_id,JSON,outcome,error, cadence, and collector run
METRIC.swap_device=Minute memory samples swap.device.size_bytes,swap.device.used_bytes,and swap.device.priority keyed by device_id swap:<path>; details carry path and kind (zram,file,or partition)
METRIC.internet_quality=network source fsm_internet. internet_connect_latency_ms stores minute targets and path, internet.loss_pct stores the detail window, internet.download_mbps stores full attempts including deferrals, internet.hour stores sealed per-path hourly summaries. Numeric speed and ICMP quality stay separate. Use idx_metrics_name_time and UTC ranges.
STATE.internet_quality=dedup_state namespace internet_quality stores decision,diagnostic,baseline,rollup and budget:YYYY-MM. Durable reservation before transfer. alerts key internet.quality:host stores incident evidence. Existing 60,300,3600 retention tiers and daily aggregates only. No migration.
TABLE.events=Deduplicated event rows with occurrence count, first seen, last seen, stable key, device identity, JSON, outcome, and error
TABLE.desktop_notifications=Private GNOME notification received/updated/dismissed history; no retention or context-index export; one event UUID per revision
TABLE.alerts=Alert lifecycle with unique active key, severity, message, notification result, occurrence count, and recovery timestamp
TABLE.hardware_inventory=Versioned hardware snapshots keyed by stable device item
TABLE.software_inventory=Versioned RPM,Flatpak,AppImage,pip,pipx,uv,npm,Cargo,Android,GNOME,launcher,icon,and manual software snapshots
TABLE.collector_runs=Start,finish,duration,outcome,error,and inserted metric/event counts per scope
TABLE.schema_versions=Applied schema migrations
TABLE.config_versions=Redacted configuration hashes and snapshots
TABLE.dedup_state=Collector deltas,alert state,cooldown,journal cursors,event coalescing,and persistent Telegram free-space baselines
STATE.telegram_namespace=notification
STATE.telegram_key=filesystem-free:<UUID_or_stable_fallback>
STATE.telegram_value=notified_free_bytes,last_observed_free_bytes,current_mount_point
STATE.telegram_retention=Notification namespace is not age-pruned;state survives service and host restarts and unmounted intervals
TABLE.metric_aggregates=Daily min,max,average,count,and problematic sample count generated before retention deletion
TABLE.summaries=Daily and weekly compact JSON summaries
TABLE.systemd_executions=Logical custom-unit runs keyed by invocation ID or deterministic fallback, with service/timer identity, start/end/duration, status, result, exit status, severity, and diagnostic message counts
TABLE.systemd_execution_entries=Idempotent structured journal entries linked to systemd_executions
TABLE.systemd_journal_checkpoints=Independent cursor, boot, recovery state, and warning per host and system/user journal scope
TABLE.systemd_journal_imports=Durable audit of one-shot import and recovery attempts
VIEW.systemd_executions_summary=Datasette-ready execution status, duration, error, and latest-message readback
VIEW.systemd_entries=Datasette-ready entry history with execution foreign key and service/timer identity
VIEW.current_alerts=Up to 100 active alerts, selected by severity and latest observation; retains alert keys, details_json, and UTC/local timestamps
VIEW.recent_events=At most 500 latest events; retains dedup keys, details_json, and UTC/local timestamps
INDEX.metrics=timestamp,name plus timestamp,and cadence plus timestamp
INDEX.events=timestamp,name plus timestamp,and device plus timestamp
INDEX.alerts=status plus severity,key plus timestamp,and unique active alert key
INDEX.inventory=snapshot and item plus timestamp for both hardware and software
INDEX.runs=name plus timestamp
INDEX.aggregates=name plus bucket
INDEX.summaries=period plus timestamp
RETENTION.software_events=permanent
RETENTION.important_events=365 days minimum
RETENTION.alerts=730 days
RETENTION.bucket=Only complete UTC calendar days older than each cadence cutoff are processed
RETENTION.batch=Each cadence and UTC day commits independently to bound memory and writer lock duration
AGGREGATE.identity=UTC day,cadence,hostname,category,name,unit,source,and device
AGGREGATE.duplicates=Rows with identical aggregate identity and timestamp keep the latest row id and record discarded count
AGGREGATE.nulls=Sample count includes null observations while numeric sample count controls mean weighting
AGGREGATE.counters=Cumulative interface and disk counters record positive deltas and reset count without treating a reset as negative throughput
AGGREGATE.merge=Late segments merge exact min,max,mean,count,and problem seconds; p95 becomes null and percentile_95_exact=false because raw distribution is no longer complete
COMPACTION.policy=No automatic full VACUUM because it blocks event writers; freed pages stay on the freelist and are reused
BACKUP.method=SQLite online backup API followed by integrity_check
BACKUP.path=/var/lib/fedora-system-monitor/backups
EXPORT.formats=JSON,CSV,text
EXPORT.bound=default and maximum row limits prevent accidental bulk personal export
DERIVED.context_index=Private projection of monitor.sqlite3 and the current ActivityWatch archive, local only.
DERIVED.context_window_schema=fedora-system-monitor.context-window.v1
DERIVED.incident_bundle_schema=fedora-system-monitor.incident-bundle.v1
DERIVED.context_layout=metadata/,timeline/YYYY/MM/YYYY-MM-DD.jsonl,incidents/<incident-id>.json,summaries/YYYY-MM-DD.json
DERIVED.context_identity=Stable record_id from monitor row id or ActivityWatch content hash; overlapping sync replaces its time slice
DERIVED.context_privacy=Raw ActivityWatch URLs are excluded; strings pass through monitor redaction

## Process history (schema v6)

Additive tables in the existing monitor SQLite: `process_scans` (UTC epoch,
boot, coverage, timing, rollup watermark), `process_identities` (boot/PID/start
and bounded process/user/unit metadata), `process_samples` (WITHOUT ROWID,
scan/identity key, counters, RSS, interval deltas), `process_hourly` (WITHOUT
ROWID, hour/name/UID/unit key, valid counts and CPU/RAM/I/O aggregates).
Foreign-key cascade removes samples with scans; identity cleanup uses the
identity/scan index. No per-metric generic records. Migration is transactional,
with verified online pre-v6 backup and SQLite/FK checks. See
[process history](../human/process-history.md) for semantics, retention and benchmark.

## Current schema (v8)

Version 7 adds indexes for current service-health lookup. Version 8 adds the
private GNOME desktop notification history through the database migration;
keep notification content out of receipts and fixtures containing real data.

PRIVATE.backup_device=/var/lib/fedora-system-monitor/private/private-settings.sqlite
PRIVATE.backup_schema=devices(purpose,filesystem_uuid) binds the optional restic probe to its volume. Root only, directory 0700 and file 0600.
PRIVATE.credentials=The 1Password reader remains separate from the device assignment.
