# Fedora System Monitor

Monitoraggio host locale per Fedora basato su Python 3, SQLite, systemd, journal,
udev e NetworkManager. Raccoglie metriche a bassa frequenza, conserva eventi e
inventari, gestisce alert con isteresi e recovery e invia lo stato a cinque Push
Monitor Uptime Kuma. Il collector filesystem esistente invia inoltre su Telegram
le variazioni cumulative di spazio libero di almeno 1 GiB.

Lo scanner dei [consumi delle unità systemd](docs/human/unit-resources.md) gira nel collector al minuto.

Il [Calendario timer Fedora](docs/human/timer-calendar.md) legge i timer di
sistema e utente all’apertura. Mostra sette giorni e simula gli incroci con
le durate reali senza cambiare la pianificazione.

## Scegli il componente

- Monitor continuo, alert e storico SQLite: [panoramica del monitor](docs/human/overview.md).
- Analisi di ventola, potenza o raccolta diagnostica mirata:
  [componente Fedora Diagnostics](components/fedora-diagnostics/README.md).
  Il componente non è avviato o installato dal monitor.

La [qualità Internet](docs/human/internet-quality.md) si consulta con
`fedora-system-monitor internet --period 24h`. Il modulo opzionale usa
i cicli esistenti, un solo monitor Kuma dedicato e lo stesso SQLite.
Distingue traffico, bitrate Wi-Fi e velocità misurata.

## Uso rapido

```bash
sudo ./scripts/install.sh
fedora-system-monitor status
fedora-system-monitor health
fedora-system-monitor alerts
fedora-system-monitor events --since-hours 24
sudo fedora-system-monitor collect five_minute
fedora-system-monitor context latest --type graphics
fedora-system-monitor context incident <incident-id>
scripts/systemd-journal-collector.sh --recent 6h --output systemd-journal.jsonl
sudo fedora-system-monitor systemd-history import
fedora-system-monitor systemd-history status
```

`scripts/systemd-journal-collector.sh` is a read-only JSONL export for custom
systemd units only. It discovers `/etc/systemd/system`,
`~/.config/systemd/user`, and (when readable) the canonical MegaVault
`services`/periodic-service registry; it never scans vendor unit directories or
unit environment files. Use `--unit name.service`, `--since`/`--until` or
`--recent 6h`, `--limit 100`, and `--output file.jsonl` to bound an export.
Each row identifies its system/user journal scope, invocation ID/group, and
deterministic timer target when applicable.

`systemd-history import` is the one-shot persistent importer. It uses the same
custom-unit discovery, reads system and user journals as structured JSON, and
writes to the configured monitor database (normally
`/var/lib/fedora-system-monitor/monitor.sqlite3`). Checkpoints are independent
per host and journal scope. First import is bounded to 24 hours; an invalid or
rotated cursor is recorded and retried from a bounded 168-hour fallback. No
periodic unit is installed by this feature.

La configurazione operativa è `/etc/fedora-system-monitor/config.toml`.
Per i servizi systemd il percorso preferito per i segreti è
`$CREDENTIALS_DIRECTORY`: `uptime-kuma.toml` e `telegram.env` vengono letti
da lì quando presenti, così le unità possono usare `LoadCredential=` o
`LoadCredentialEncrypted=`. Il percorso predefinito Kuma usa ora `FEDORA_SYSTEM_MONITOR_KUMA_ENV`, campo
`KUMA_TOML_BASE64`, attraverso il runtime Bitwarden Fedora root o desktop.
Ogni ciclo di raccolta legge il vault una volta e mantiene i campi solo in memoria
fino alla fine del ciclo; il ciclo successivo usa la versione corrente. Le
letture fuori dal ciclo, incluse quelle del daemon, recuperano la versione
corrente a ogni richiesta. Un errore non riattiva il vecchio file locale. Il
TOML conserva categorie e politica di
trasporto. I file nativi systemd e i percorsi espliciti diversi dal vecchio
predefinito restano provider intenzionali e devono essere `0600`.
La copia precedente resta solo per il ripristino. Il runtime root richiede la
registrazione della stessa entry nella propria mappa dei riferimenti.
L’invio Telegram passa esclusivamente dal helper condiviso `telegram_notify.py`,
installato come pacchetto Python `telegram_notify`.
Il timer di context indexing correla inoltre il DB locale con il mirror ActivityWatch e produce timeline/bundle incidenti bounded; la pubblicazione Git del repo derivato è opzionale e fail-closed. Vedere [Context Index](docs/human/context-index.md).

Vedere [overview](docs/human/overview.md),
[Kuma](docs/human/uptime-kuma.md) e
[troubleshooting](docs/human/troubleshooting.md).

## Telegram notification history

The separate account-level collector in `scripts/telegram_history_collector.py` reads only the peer in the local `TELEGRAM_CHAT` setting and writes text/metadata to the private `gernalix/telegram-notification-history` repository. Install its isolated runtime and disabled user units with `bash scripts/install-telegram-history-runtime.sh`; fill `~/.config/fedora-telegram-history/collector.env` locally, then bootstrap the Telethon account session explicitly with:

```bash
runtime="$HOME/.local/libexec/fedora-telegram-history"
flock --shared "$runtime/.dependency-update.lock" env PYTHONPATH="$runtime/packages" \
  /usr/bin/python3 -S -P -B "$runtime/telegram_history_collector.py" login \
  --config "$HOME/.config/fedora-telegram-history/collector.env"
```

After successful login, enable the timer with `systemctl --user enable --now telegram-notification-history.timer`. The periodic service never starts an interactive login. Credentials, session files, and binary media stay outside Git.

The three Telegram services use the same flat package directory and share its
update lock with FEU. The installer keeps the preceding directory for recovery.

## Sviluppo

L'archivio locale delle esecuzioni, gli hook Bash/Ptyxis e gli adapter RDC/Codex sono descritti in
[Archivio esecuzioni](docs/human/execution-archive.md). Comandi: `ea search`, `ea capture on/off`, `ea pause/resume`; safe automatico e full con consenso esplicito.
Controlli: `ea disable` / `ea enable`. In safe i comandi generici hanno soli
metadati; full acquisisce output visibile con consenso e guard conservativi.
RDC usa la propria `defaultShell`; Codex usa il hook ufficiale `PreToolUse` per
le sole chiamate Bash. Nessun archivio, transcript o messaggio di chat viene
letto o importato.

```bash
PYTHONPATH=src PYTHONWARNINGS=error python3 -m unittest discover -s tests -q
python3 -m compileall -q src
git diff --check
```

Versione: `1.3.1`. Attività: `482731`.

### Oracle probe credentials from Bitwarden

The Oracle probe unit requires the matching `fedora-system-monitor-oracle-credentials.service`
template to finish successfully before `LoadCredential`. The existing Oracle
`bws-files` runtime decodes only `ORACLE_PUSH_TOML_BASE64` from
`ORACLE_SYSTEM_MONITOR_PROBE_ENV` into root-private temporary files under `/run`.
The native parser and endpoint mapping remain unchanged. Each new job start
refreshes the credential snapshot; jobs already running retain their startup
credentials. A failed vault read blocks startup, with no fallback to the legacy
TOML. Install the producer together with the consumer template after registering
the reference in the Oracle runtime; preserve protected legacy configuration for
rollback. Do not run probes or send Kuma heartbeats as an installation check.
