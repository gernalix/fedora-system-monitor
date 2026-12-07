# Fedora Diagnostics: source-only component

Choose the relevant section:

- [Metric ownership](#metric-ownership): diagnose why a metric belongs to one source but not the other.
- [Verify fixtures](#verify-fixtures): check the component without collecting host data.
- [Deployment and rollback](#deployment-and-rollback): understand what is deliberately not changed.
- [Offline defensive review](#offline-defensive-review): classify supplied evidence without host or firmware access.

## Metric ownership

| Need | Owner |
| --- | --- |
| Continuous host state, alerts, SQLite history and its scrape exposition | Fedora System Monitor. It emits `fedora_system_monitor_*` from the monitor database. |
| Fan/power/GPU and bounded CPU/interrupt diagnostics, including nodes with absent sensors | Fedora Diagnostics. Its optional donor runtime writes `fedora_diag_*` as a Node Exporter textfile and reuses existing Prometheus data. |
| A bounded, sanitized archive for an explicitly authorized diagnosis | Fedora Diagnostics CLI. The archive is private, not a second monitored data store. |

The archived diagnostics code keeps the existing sanitization, checks, query
budgets and hash/ZIP handling. Fan correlation is not causation, missing readings
are not zero values, and AMD APU PPT is not a GPU-only power reading. Do not copy
an archive, derived telemetry, settings, log or database into source control.

## Offline defensive review

- `intrusion_policy.py` extracts only `trusted` and the rolling
  `Policy` from the donor's GNOME guard. It accepts caller-provided event
  metadata and timestamps. Its trigger is a classification only: it never
  reads the journal, checks the screen, changes system state or shuts anything
  down. A matching fixture is not proof of trusted live event origin.
- `boot_evidence.py` adapts the section comparison and observation checklist
  from the donor's Verified Boot source into pure comparisons. It distinguishes
  missing/malformed observations from failures for Secure Boot, measured UKI,
  TPM, SELinux and boot-state criteria. It never acquires the evidence, verifies
  a signature itself or authorizes a boot change.

For those paths, extend `test_defensive_review.py` with synthetic fixtures
only. A prototype returning no mismatches does not establish a trusted boot.

## Verify fixtures

From this component's directory:

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

These fixtures verify bounded metrics, fan statistics, private data
redaction, ZIP integrity and denial of unsafe paths without starting a service
or invoking a real collector. Run the separate monitor's reporting fixture
from the repository root to verify its SQLite-based exposition.

## Deployment and rollback

Source copied from [Fedora Diagnostics commit 389bfed](https://github.com/gernalix/fedora-diagnostics/tree/389bfed7526e9010d2781988381202a357ca4f41)
with its independent version 1.2.0 and NV 2. No live acceptance follows from
these offline checks. Monitor installers, units, timers, paths and
credentials are unchanged, and do not install this component. Never start a
second copy of either producer or redirect the other component's output.

The donor retains its entire `deploy/` tree (diagnostics timer and wrapper,
Node Exporter/Prometheus configuration, intrusion/enforcement and forensic
capture), full `verified-boot/` and SELinux/TPM platform tooling, live
`intrusion_guard.py`, their platform-coupled tests, historical `docs/`,
project metadata and operational command registration. Those files remain
there because they are host-dependent, change sensitive state, or carry
historical/host-bound evidence; the source-only review above needs none of
them. The nested component has neither install scripts nor unit templates.

Any further migration must be a separate, owner-approved change that
reconciles registrations and deployment/rollback paths without retiring the
donor prematurely. Reverting this candidate would not alter any live service,
textfile, database, or boot state.
