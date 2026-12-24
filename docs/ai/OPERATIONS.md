CADENCE.minute=CPU total,load,RAM available and used,swap,critical filesystems,essential Internet,battery,power,fan tachometers,and monitored services
CADENCE.five_minute=All relevant local mounts and inodes,Telegram cumulative free-space delta,interface counters and rates,Wi-Fi,IP,gateway,latency,Internet,temperatures,top five processes,process and zombie counts,file descriptors,failed services,and external disks
CADENCE.fifteen_minute=Disk I/O and rates,recent kernel I/O errors,VPN,network stability,Wi-Fi disconnect count,expected mounts,and privacy-bounded copy or backup processes
CADENCE.internet_quality=Existing fast minute and five_minute workers, UTC hourly slot for the adaptive test within five_minute, one delayed alternate verification per episode. No route changes and no additional timer. Skip busy, metered or unknown paths. Read internet --period 24h or 7d,30d,90d and --incidents or --json.
CADENCE.internet_deploy=See docs/human/internet-quality.md for scoped rehearsal, install, rollback, private state, authenticated Kuma setup, and marker readback. A paused or missing monitor and an uninstalled source are not active monitoring.
CADENCE.hourly=Software/update snapshot,DNF and Flatpak history deltas,manual metadata deltas,database and journal size,non-waking SMART summary,uptime,boot,reboot advice,and kernel comparison
CADENCE.daily=Full inventories,detailed SMART/NVMe,battery health,Btrfs device and scrub health,directory sizes,DB integrity,backup,retention,daily summary,and unit validation
CADENCE.daily_summary=Daily maintenance builds the optional idx_metrics_daily_other_latest index after the verified backup and retention. The report also reads older backups without that index. The first build can briefly hold the SQLite writer.
CADENCE.daily_integrity=The daily integrity metric comes from the full live database check after retention. The online backup still has its own full validation before retention. If daily maintenance aborts before producing a full live result, a quick check attempts to preserve live health diagnostics and the original maintenance failure remains authoritative.
CADENCE.daily_resources=Daily maintenance records resource_phases for summary, backup copy, optional restore or prefetch, full backup integrity, byte comparison for restored images, retention, summary index and live integrity. Each record includes phase wall time, worker CPU and available cgroup memory counters at the start and end. The memory peak covers the whole invocation up to that point.
CADENCE.weekly=Full self-validation,systemd verify,database growth,index and integrity checks,retention,inventory comparison,configuration validation,and source availability
CADENCE.alert_state=Metric conditions share one SQLite transaction per collection. Release it before external commands and notification delivery. After a timeout the coordinator records failure on its own interrupted run with counts of committed samples. The Kuma category message includes the failed scope. The configured deadlines still apply.
CADENCE.fast_lock=Minute collection and its Kuma heartbeats never wait for a maintenance-held slow lock. Due five/fifteen-minute work is explicitly deferred without advancing last-success and retried by the next fast tick; existing alerts remain active. Explicit slow jobs retain normal locking and failures.
CREDENTIAL.kuma_fanout=Service heartbeat workers inherit the coordinator's per-collection credential snapshot through independent Context copies. One vault retrieval serves the collection; the next collection retrieves again. No worker caches credentials beyond that collection.
EVENT.device=Block and USB add,change,remove,mount,unmount,mount failure,unsafe removal,read-only transition,I/O error,USB reset,and known-label presence
EVENT.network=Wi-Fi connect/disconnect,SSID/interface/IP/default route changes,gateway and Internet transitions,VPN,NetworkManager state,suspend,and resume
EVENT.system=Boot,clean shutdown,reboot,suspend,resume,unclean boot,panic,oops,OOM,failed units,coredumps,hardware errors,critical thermal,and read-only remount
EVENT.software=DNF,RPM,PackageKit,Flatpak,manual metadata,AppImage,pip,pipx,uv,npm,Cargo,Android,GNOME extension,launcher,and icon deltas
THRESHOLD.disk=Warning below 20 percent, critical below 10, emergency below 5, absolute warning below 10 GiB, recovery hysteresis 2 percentage points. Optional S4 uses standard capacity thresholds while mounted. Use the current filesystem UUID locally with required=false. Retire old UUID exemptions and overrides after reformatting.
THRESHOLD.small_fs=Filesystems at most 5 GiB use a proportional 128 MiB free floor instead of the 10 GiB absolute rule
THRESHOLD.inode=Warning below 15 percent,critical below 5,2 percent recovery hysteresis
THRESHOLD.cpu=Warning above 90 C for 300 seconds,critical above 95 C,recovery 5 C below threshold
THRESHOLD.nvme=Warning above 70 C for 300 seconds,critical above 80 C,recovery 5 C below threshold
THRESHOLD.ram=Warning above 90 percent for 300 seconds,critical above 95 percent,5 percent recovery hysteresis
THRESHOLD.memory_pressure=Zram used percent is informational and never alerts alone
THRESHOLD.memory_warning=MemAvailable below 10 percent plus PSI,swap-out,or reclaim evidence;or PSI some at least 10 percent
THRESHOLD.memory_critical=OOM delta,PSI full at least 5 percent,or MemAvailable below 5 percent with severe activity
THRESHOLD.memory_inputs=MemAvailable,PSI some/full avg10,swap in/out bytes per second,reclaim pages per second,OOM delta,zram compression and writeback
ALERT.memory_oom_risk=Existing memory.pressure_level alert is the anti-OOM guard;warning/critical transitions include MemAvailable,swap occupancy,PSI some/full,and up to three current top-RAM processes sampled only while pressure is active
THRESHOLD.smart=Critical health,spare below 10 percent,used life at least 100 percent,media errors,error log,or failed self-test alert;standby rotational devices are not woken
THRESHOLD.battery=Wear and temperature alert only when configured anomaly thresholds are crossed;missing optional temperature is informational
THRESHOLD.btrfs=Nonzero device stats or last scrub errors alert in Storage
THRESHOLD.network=Wi-Fi down 120 seconds,Internet down 180 seconds,three disconnects in 30 minutes,two recovery samples
THRESHOLD.services=Three restarts within 15 minutes indicates restart loop
ALERT.cooldown=Unchanged active alerts are not re-notified and default reminders are bounded to six hours
ALERT.recovery=Crossing hysteresis or receiving a native recovery closes the active alert and sends one recovery
ALERT.filesystem_read_only_recovery=Require post-incident read-write journal evidence for the same filesystem UUID and a writable PID 1 mount. Exact emergency_ro or shutdown options veto recovery across views of that UUID; errors=remount-ro alone is policy, not current state. This is alert reconciliation, not proof that an archive is readable.
ALERT.filesystem_backing_presence=A PID 1 mount and mapper node can remain after a physical backing path disappears. Inspect current mounts and the mapper's sysfs slaves; a dangling dependency or missing block node is not evidence that the disk is mounted safely. USB enumeration, USB authorization, a live LUKS mapping, a clean mount and independent file readback are distinct checks; a directory stat proves metadata access only. Keep the incident open until the same backing identity is present and the requested data has a separate readback. Do not mount, remount, repair, or wake a standby disk merely to classify an alert.
ALERT.running_oneshot=A oneshot observed during activation leaves its service.active alert unchanged until a later sample establishes the outcome. During start-pre, start and start-post, use only a previous unexpired completed success for Kuma freshness. An intervening failure prevents reuse until another successful exit is observed.
ALERT.host_partial_recovery=Keep the Host liveness heartbeat and its local alert count. A recovery alone must not report an unchanged subset of known alerts as a new outage. New alerts and higher severity still notify.
ALERT.compositor_recovery=Only the compositor-watch PID transition may recover after a healthy five-minute collection. Require an active Wayland session, a stable replacement GNOME Shell for at least 300 seconds, the same bus owner before and after a non-activating peer ping and an unchanged alert row and occurrence count. Preserve journal faults and core dumps.
ALERT.aggregate=Each Kuma category receives one health status summarizing all active category alerts
TELEGRAM.delta=Send one concise message per filesystem when absolute free-space change from the last delivered baseline is at least 1GiB;smaller changes remain cumulative
TELEGRAM.reference=First observation initializes silently;delivery or shared-policy suppression advances baseline;failed delivery preserves baseline for retry; suppression is not reported as delivery
TELEGRAM.identity=Prefer filesystem UUID;fallback is a stable source hash;mount-point changes do not reset state;duplicate views of one filesystem collapse to one canonical mount
TELEGRAM.format=Human-readable space increase/decrease,available GiB and suggested action;warning for decrease,info for increase
TELEGRAM.credentials=For access follow [1Password in MegaVault](https://github.com/gernalix/MegaVault/blob/master/ai/MEGAVAULT_PROTOCOL.md#ingresso-operativo-per-ogni-login). See ARCH.telegram_credentials in PROJECT.md for the default transport and explicit overrides.
TELEGRAM.transport=Installed top-level telegram_notify.send_alert;title Spazio su Fedora;stable filesystem event key;STATE_DIRECTORY policy SQLite when available;old helpers fail closed without send_message fallback
ALERT.io_recovery=Point I/O alerts recover only after a successful fifteen-minute collector sees no matching event for one complete journal lookback
ALERT.software_recovery=DNF Started is nonterminal and retried;only terminal failure opens an alert and terminal success recovers it
KUMA.system=Fedora Host monitor ID 39 at 180 second heartbeat
KUMA.storage=Fedora Storage monitor ID 40 at 480 second heartbeat
KUMA.network=Fedora Network monitor ID 41 at 180 second heartbeat
KUMA.services=Fedora Services monitor ID 42 at 180 second heartbeat
KUMA.http_rejection=Push delivery failures retain the numeric HTTP status in the collector result. URL, response body and push token stay private.
KUMA.software=Fedora Software monitor ID 43 at 5400 second heartbeat
KUMA.mapping=memory,temperature,CPU,kernel,OOM,and lifecycle map to system
KUMA.mapping=filesystem,SMART,I/O,read-only,mount,USB,and external device alerts map to storage
KUMA.mapping=Internet,gateway,Wi-Fi,VPN,and NetworkManager alerts map to network
KUMA.mapping=failed service,restart,and restart loop alerts map to services
KUMA.oneshot_completion=Before sending a stale activation, the monitor can confirm a newer successful completion with a two-second read of the same systemd manager. The sample and exit must both be fresh. The historical observation stays unchanged. Standalone reports keep their separate proof policy.
KUMA.standalone_running_job=A fresh standalone health receipt supplies freshness while its oneshot is activating, because minute sampling can miss intervening completions; stale receipts/samples, failed invocations and restart loops remain unhealthy
KUMA.mapping=updates,DNF,Flatpak,inventory,and software transaction alerts map to software
SECURITY.units=NoNewPrivileges,ProtectSystem strict,ProtectHome,ProtectKernelTunables,ProtectKernelModules,ProtectControlGroups,ProtectKernelLogs,ProtectHostname,ProtectClock,RestrictSUIDSGID,RestrictNamespaces,LockPersonality,and MemoryDenyWriteExecute
SECURITY.capabilities=Base collectors receive CAP_DAC_READ_SEARCH,CAP_SETGID,and CAP_SETUID for read-only user inventory
SECURITY.smart_capabilities=Only hourly and daily receive CAP_SYS_ADMIN for native NVMe and CAP_SYS_RAWIO for USB NVMe SCSI passthrough;live sandbox tests proved each requirement
SECURITY.other_capabilities=CAP_DAC_OVERRIDE remains absent;fast,five-minute,fifteen-minute,weekly,event,device,and lifecycle units do not receive SMART-specific capabilities
SECURITY.paths=Write access is limited to state and runtime directories and sensitive home credential paths are inaccessible
SECURITY.network=Only UNIX,IPv4,IPv6,and netlink families are permitted where required
OPS.add_expected_disk=Set storage.expected_devices to an inline array such as [{ label = "Ventoy", required = true }] in /etc/fedora-system-monitor/config.toml then run config-check
OPS.add_service=Add the exact unit to services.essential or services.secondary then run config-check and collect minute
OPS.change_threshold=Edit the relevant thresholds table then run config-check and the matching collector
OPS.kuma_secret=Never copy endpoint values into repository files, issue reports, or command lines
OPS.kuma_paused=notifications.kuma_paused_monitors defaults to []. Only opt in after the Kuma owner confirms paused IDs and matching recipients. Recheck before remapping. Remove the local selection before remote reactivation. See docs/human/uptime-kuma.md. Preserve local evaluation, history, alerts, credentials and aggregate reports. A paused locally result is neither attempted nor delivered. Check ordinary collections and active remote receipts without synthetic pushes.
OPS.telegram_secret=Use TELEGRAM.credentials above. Never restore the former default file on failure. Check telegram_free_space in the scheduled five_minute receipt without exposing tokens or chat IDs.
OPS.telegram_test=Real tests must be explicitly authorized and labeled TEST;normal regression tests mock telegram_notify.send_alert;no package installation or live send during source validation
OPS.logs=Use journalctl units because no separate unbounded text log is maintained
OPS.wakeups=Approximately 60 fast timer wake-ups per hour plus one hourly run and event-native wakes; five and fifteen minute work is folded into fast wakes
OPS.udev_remove=RUN systemctl --no-block is retained only for remove because live udev and device-mapper tests prove it exits immediately and starts a bounded oneshot outside the worker
OPS.database_compact=WAL checkpoint TRUNCATE plus PRAGMA optimize reuses free pages and intentionally avoids automatic full VACUUM
OPS.dashboard=fedora-system-monitor dashboard;timeline;trends;service-history are bounded read-only SQLite views
OPS.prometheus=Start fedora-system-monitor-prometheus.service explicitly or run prometheus CLI;default bind=127.0.0.1:9109;unit remains disabled unless intentionally enabled
CADENCE.context=Every 15 minutes correlate monitor events/alerts/key metrics with ActivityWatch foreground/AFK/tab projection
OPS.context_query=fedora-system-monitor context around <timestamp>;context incident <incident-id>;context latest --type <type>
OPS.context_sync=fedora-system-monitor context sync; resumes from last-sync with overlap and bounded catch-up
OPS.context_publish=Local export only. Keep context.git_push false. Preserve historical repositories offline.
SECURITY.context=Operator-owned local projection, 0700 directories and 0600 files. The context unit has no network access. No Git transport or Git output path is allowed.

FEATURE.resource_rescue=Existing events daemon PSI/adaptive thread; user-owned event-driven UI oneshot; no second continuous daemon/timer; numeric state only in existing SQLite
OPS.resource_rescue=fedora-system-monitor resource-rescue status --json
LINK.resource_rescue=docs/human/resource-rescue.md
FEATURE.chrome_rescue=Own least-privilege extension panel; Stable per-tab CPU/RSS/I/O unavailable; explicit confirmed tabs.discard/remove; one-message capabilities-only native host; manual Chrome UI activation required

## Safe runtime verification

Agents may independently perform bounded, non-mutating verification of the
installed monitor on Fedora within the authorized task, using existing
permissions. Examples are report commands such as `status`, `health`,
`metrics` and `alerts` without `--resolve`, unit status and bounded journal
reads, and inspection of current collector receipts and existing scheduled
samples. Use non-waking storage and sensor checks, and preserve privacy when
reporting results. No separate confirmation is required for such checks.

Keep automated source regressions isolated with temporary databases and
mocked transports. The existing `fedora-system-monitor test --system` can
serve as a host self-test once the installed implementation and its bounded
probes are verified to use temporary state, without sending alerts, changing
services or waking standby disks. For database integrity verification prefer
the latest existing maintenance receipt or a consistent temporary copy:
`fedora-system-monitor --database <isolated-copy> db-check`. The current
`db-check` opens and initializes the configured database and records a
configuration version, so running it against production is not read-only.

Actual production collection, installation, service restarts, device changes,
and notification delivery must be separately authorized for their effects.
Never inject synthetic alerts or heartbeat transitions into production.
Report isolated test results and observations of real runtime separately;
an existing scheduled collection is an available source of evidence.

## Telegram archive API credentials

`telegram_history_collector.py` and `telegram_autodelete_archiver.py` retrieve
only `TELEGRAM_API_ID` and `TELEGRAM_API_HASH` from `FEDORA_TELEGRAM_API_ENV`
through `~/.local/bin/op-credential` at each process start, before creating a Telethon client.
Both installers stage `scripts/telegram_api_credentials.py` next to the archive scripts
under the dependency and session locks. The launchers load this sibling by path
because Python safe-path mode excludes the script directory. FEU can replace the
packages independently. Vault failure stops execution. Old API values are ignored.
The two strict units need the reader's pre-created private directory
`%t/1password-workflows`. Keep the rest of the user runtime tree read-only.
The remaining peer/archive paths and authenticated session files retain their
native custody. Existing watchers retain their startup snapshot until a normal
restart. The optional receipt watcher needs the API pair followed by the two
selected fields from `FEDORA_TELEGRAM_ENV`. Its nested reader must preserve the
first pair. Keep disabled timers off. Verification must never initiate login,
collect chat data or send messages.

## Switching the 1Password readers

Verify the target reader and the assigned fields before activation. Preserve the
installed files and their modes. Update only the affected modules and templates.
The reader owner must prepare the two private directories under /run and /var/lib
at boot. Keep strict filesystem protection on the collector and event units.
Only those two directories need write access for reader state. Missing paths
must leave telemetry running even when the reader cannot serve notifications.
Keep the shared `telegram_notify` transport and alert policy with their owner.
The default Kuma reader asks for `KUMA_TOML_BASE64` once per collection that needs
it, including failed lookups. Each child returns its selected fields through a
private pipe. Preserve all explicit systemd credentials and custom file providers.
Inspect the next scheduled collection and existing heartbeat timestamps.
For rollback restore matching files only with a verified compatible reader.
Never switch providers automatically after an access error.

### Verifiche degli interventi e confronto all’avvio

Usare il comando utente `fsm-resources` sullo stesso database del campionatore. Il timer esistente continua a raccogliere le misure. Per scegliere un incidente ordinare con `rank --metric io_ops_min --order persistent` oppure usare `next` per il superamento relativo più alto fra le metriche.

Le metriche I/O dei servizi contano i dispositivi di archiviazione alla base
della gerarchia a blocchi. Le metriche di memoria possono rilevare la pressione
da swap quando il sistema usa zram.

```bash
fsm-resources case --id 4625 --verify --background --intervention archive-b04470a
fsm-resources case --id 4625
fsm-resources case --id 4625 --receipt TOKEN
fsm-resources changes --minutes 15
fsm-resources changes --cursor CURSORE
fsm-resources boot --minutes 15 --compare 3
```

Avviare la verifica subito dopo la modifica. La stessa etichetta per lo stesso incidente restituisce lo stesso token. Un intervento diverso riceve una nuova etichetta. Il processo systemd utente termina alla fine della verifica. La ricevuta conserva il valore dell’avviso al momento della richiesta, le misure successive e l’esito del controllo funzionale. Aggiungere come ultimo argomento `--probe /percorso/assoluto/del/controllo` per eseguire il test del servizio. Il codice di uscita indica l’esito. Per un ciclo cgroup identificabile dall’output del controllo si può aggiungere `--expect-change` prima di `--probe`. Il valore economico di un intervento va misurato con lo stesso carico prima e dopo. I campioni del cgroup comprendono anche altre attività del gruppo.

`changes` restituisce il cursore per la lettura successiva dello stesso database e dello stesso archivio utente, anche quando non ci sono novità. Conservare il cursore dopo aver consumato il risultato. Una ricaduta è una nuova apertura per la stessa unità e metrica dopo un rientro documentato. La storia degli interventi è privata in `$XDG_STATE_HOME/fedora-system-monitor/resource-triage/interventions.sqlite3` (default `~/.local/state`).

`boot` usa i record di avvio e i campioni conservati. Il picco CPU somma i processi con intervalli osservabili nella stessa unità (basename) e 100% equivale a un core. La persistenza riporta i campioni consecutivi ad almeno un core o 6.000 operazioni a blocchi/min. I dati I/O storici coprono le prime cinque unità di ciascun campione. I secondi coperti escludono gli intervalli fra scansioni superiori a 90 secondi. I nomi delle app desktop riconosciute indicano la prima presenza osservata, inclusi gli avvii automatici. Una finestra priva di dati rimane esplicita.

Quando mancano le scansioni di un avvio, il comando di confronto sul database di produzione consulta in sola lettura fino a tre backup successivi alla finestra, entro sette giorni. Identifica ogni avvio tramite il suo boot ID e indica il file sorgente. Per un altro database si può indicare esplicitamente la directory con `--backups DIR`.

La quota dell’archivio esecuzioni somma le dimensioni dei file degli eventi chiusi durante l’indicizzazione. Misura a ogni controllo i file della radice, gli eventi attivi e le directory sconosciute. Al primo accesso dopo 15 minuti, dopo il riavvio, dopo la morte di un writer sotto lock e durante il recupero rilegge le dimensioni degli eventi chiusi. Le modifiche manuali a un evento chiuso possono emergere al riconteggio. Prima di eliminare un originale per quota o troncare una cattura per una stima eccessiva, verifica i byte sul filesystem.

### Distinguere un servizio utente attivo da un picco storico

Conferma manager/UID, unità e `InvocationID` prima di classificare un
allarme. Una voce Chromium non identifica da sola il programma; non
interrompere Chrome o ChatGPT Desktop per deduzione dal nome. Un picco
di un'invocazione già terminata non equivale a carico corrente.

Da `9813eac`, il collector interroga direttamente il bus systemd
dell'operatore, senza creare unità helper, in
`capsules/collectors/unit_resources.py`; non dedurre inattività da un bus
non raggiungibile. La vista delle ricevute in
`capsules/reporting/resource_followup.py` consulta il ledger in sola
lettura; una scadenza resa a video non prova che sia stata scritta.
I test mirati sono `test_unit_resources.py` e
`test_resource_followup.py`.

**Prova di recupero 2026-12-06:** il deploy di `9813eac` e il rientro
dell'avviso Twig dopo due campioni consecutivi della stessa invocazione
attiva sono riportati dall'executor di Kuma. È una prova per quel caso,
non per tutti gli avvisi di Fedora Services. Controlla il collector,
poi l'aggiornamento della vista Kuma separatamente.

### Un avviso chiuso si riapre sotto soglia

Confronta l'ultima osservazione persistita con il momento della chiusura
e con i nuovi campioni. Da `8b3e4ac`, una chiusura registrata più recente
resetta lo stato precedente del collector senza cancellare la storia;
due nuove osservazioni sopra soglia possono ancora aprire un vero avviso.
Non simulare il rientro con un push verde.

**Prova 2026-12-06 riportata dall'executor:** dopo il deploy di
`07bc874`, l'avviso del registratore Eufy è rimasto chiuso per due
cicli e il registratore ha continuato a scrivere. Ciò non convalida
altri avvisi né la soglia per CPU accumulata su servizi longevi.

### La finestra del journal è vuota ma l’avviso non rientra

Su Fedora con `journalctl` 262, la lettura in avanti con entrambi i
limiti temporali può risultare vuota pur contenendo eventi. Da
`5d572a1`, `journal_window` in
`src/fedora_system_monitor/capsules/collectors/unit_resources.py`
legge al contrario, mantenendo entrambi i limiti, il boot e il limite
di righe. Le quantità sommate e i picchi non dipendono dall'ordine.
Una finestra vuota non prova da sola che l'unità non sia mai rientrata.

Controlla il test mirato e distingui il riscontro a posteriori dal
runtime effettivamente installato, dai nuovi campioni e dallo stato in
Kuma. Il replay ha ritrovato evidenza di rientro per l'analisi Eufy e
la sincronizzazione Git. In seguito l'executor ha riportato deploy
riuscito e rientro Eufy. L'avviso Git è stato chiuso nel collector dopo
riscontro di due esecuzioni sotto soglia, mantenendo lo storico; il
nuovo stato in Kuma va verificato separatamente. Se la sessione non
consente il deploy, consegnalo all'operatore autorizzato; non aggirare
il vincolo.

### Picco del backup SQLite: distinguere cache e memoria del processo

Copia e verifica d'integrità sono fasi distinte. Misura picco del
cgroup, memoria anonima, cache dei file e attese I/O separatamente, su
un backup isolato. Confronta con il profilo del job ordinario prima di
cambiare l'avviso o semplificare il controllo.

**Prova 2026-12-06 riportata dall'executor:** `quick_check` è riuscito
in 2m38s ma ha raggiunto 4,7 GiB, quasi tutti di cache dei file.
Il confronto con `integrity_check` è stato interrotto per I/O; non
stabilisce un confronto completo. Non sostituire il controllo
d'integrità con quello rapido per risolvere questo avviso di memoria.

Da `f24009d`, leggi i record `resource_phases` della prima esecuzione
giornaliera conclusa con il nuovo runtime. Il picco cgroup è cumulativo
dall'avvio del job: non attribuire il suo valore assoluto a tutte le fasi.
Confronta tempi, CPU e contatori prima/dopo ciascuna fase. Il deploy
riportato il 2026-12-06 non dimostra l'esito del primo giro misurato.

Prima di proporre una compattazione, confronta dimensione del database
e pagine già libere, senza riscrivere il file. Nella stessa verifica il
database occupava 6,1 GiB e le pagine libere circa 2 MiB: non c'era
abbastanza spazio recuperabile da giustificare la compattazione per
questo sintomo. Il dato vale per quel campione, non per ogni backup.

### Lettura della copia giornaliera su supporto rotazionale

Il coordinatore mantiene il lock dei lavori lenti e crea una directory
privata temporanea nella destinazione. Il worker verifica il nome fornito
dal coordinatore, il proprietario e i permessi. Esegue un solo backup
online con SQLite. Il limite complessivo rimane di 1 200 secondi.

**Ripristino di prova.** Per una copia giornaliera di almeno 64 MiB su
un altro dispositivo riconosciuto come rotazionale da sysfs, il
coordinatore può predisporre una seconda directory privata temporanea
`.fsm-verify-*` accanto al database in uso. Il disco di origine deve
conservare, oltre allo spazio per il file, il maggiore fra 8 GiB, un’altra
volta la dimensione della copia e il 10% della capacità. Il controllo si
ripete sulla dimensione effettiva della copia chiusa. La directory deve
appartenere all'utente del processo, essere vuota e avere permessi 0700.

1. In `backup_restore` il worker rilegge in ordine il file chiuso sulla
   destinazione. Scrive il ripristino temporaneo con permessi 0600 nella
   directory privata e attende la sincronizzazione del file. I blocchi
   sono di 1 MiB. Il database attivo continua ad accettare scritture.
2. In `backup_integrity` esegue il [controllo SQLite completo](https://www.sqlite.org/pragma.html#pragma_integrity_check)
   sul ripristino. Apre esclusivamente il file temporaneo già esistente
   con `mode=rw` e imposta `query_only=ON` e `trusted_schema=OFF`.
   Su Fedora con SQLite 3.54.1, `mode=ro` ha restituito `ok` davanti a
   una violazione di `CHECK` creata nella prova. Il test di regressione
   richiede che questa violazione impedisca la pubblicazione.
3. In `backup_compare` confronta tutti i byte del file verificato con
   una seconda lettura sequenziale della copia da pubblicare. Verifica
   identità e stabilità dei file. I conteggi positivi `restored_bytes`
   e `verified_bytes` devono coincidere con la dimensione della copia.
   Prima della pubblicazione elimina il file del ripristino.

Una volta iniziato il ripristino, errori di lettura, scrittura, verifica,
confronto o rimozione fermano la manutenzione. Non viene promossa la
copia incompleta. Il confronto verifica i byte letti dal sistema operativo
e non diagnostica lo stato fisico del supporto.

**Verifica diretta.** Se il ripristino non è applicabile o manca spazio
prima di iniziarlo, SQLite controlla direttamente il file di destinazione.
Per copie fra 64 MiB e 8 GiB inclusi su un altro dispositivo riconosciuto
come rotazionale, FSM può preparare le pagine prima di
`backup_integrity`. La fase `backup_prefetch` usa una
mappatura in sola lettura e `MADV_POPULATE_READ` su blocchi di 256 MiB.
La memoria dei file resta recuperabile dal kernel. Il processo non
accede ai dati attraverso la mappatura.

Prima di ogni blocco servono almeno 4 GiB disponibili e almeno 1,5 volte
la dimensione del file. La pressione di memoria PSI full media su 10 s
deve essere inferiore al 2%. Con RAM insufficiente, misura di RAM o PSI
assente o suggerimento non supportato si passa direttamente al controllo
completo. Nella verifica diretta solo con preparazione completa la cache
SQLite della connessione alla copia passa a 32 MiB fino alla chiusura.

Con RAM sufficiente, se la pressione supera o raggiunge la soglia, FSM
ricontrolla ogni secondo per al massimo 20 s totali dentro i 1 200 s
esistenti. Si ferma anche se, fra due misure, kswapd ha esaminato almeno
256 MiB di pagine e il contatore di uscita in swap è cresciuto. In tal
caso una parte già preparata potrebbe essere stata rimossa. Appena le
condizioni lo permettono, FSM può ripartire dall’inizio della medesima
mappatura una sola volta. I contatori facoltativi di /proc/vmstat sono
globali. Non attribuire l’attività di swap al solo monitor. Il limite di
attesa esaurito comporta il normale controllo completo senza preparazione.

La presenza di `backup_prefetch` indica un tentativo. Leggere `prepared`,
`reason`, `waits`, `restarted` e `chunks` in `resource_phases` oppure nel
marcatore `daily_end`. I blocchi includono eventuali ripetizioni. Anche
una preparazione completa lascia le pagine recuperabili dal kernel.

**Pubblicazione.** In entrambi i percorsi il controllo della copia deve
concludersi prima della retention. Il controllo completo sul database
attivo dopo la retention resta indipendente. Per valutare il ciclo
ordinario sommare le durate delle fasi `backup_*` ed esaminare le attese
I/O e la pressione di memoria. Distinguere gli errori di inventario dal
superamento del tempo massimo.

Solo la copia verificata riceve il nome definitivo, tramite un hard link
sullo stesso filesystem. Una collisione, un file SQLite ausiliario
non vuoto o un filesystem privo di
hard link impediscono la pubblicazione. All’uscita del worker, anche in
caso di timeout gestito, il coordinatore rimuove le directory create.
Una perdita di alimentazione può lasciare un residuo nascosto. I file
precedenti alla modifica restano invariati. Accertarne la validità con
la ricevuta del relativo giro prima di considerarli utilizzabili.

Il comando `collect daily` restituisce 1 per manutenzione fallita o
ricevuta incompleta. Con controlli negativi o incompleti non avanza
`last-success:daily`. Verificare insieme `backup_verified`, il nome della
copia, `retention`, `db_check.ok`, `integrity=["ok"]`, indici e assenza
di errori delle chiavi esterne. Gli avvisi di inventario rimangono
visibili come `partial` anche quando la manutenzione è completa. Il
controllo rapido di ripiego rimane diagnostico. La rotazione a 14 copie
giornaliere, 8 settimanali e 12 mensili avviene dopo il controllo
positivo del database attivo. Un test isolato con `test_daily_backup.py`
esercita anche l’interruzione durante l’esecuzione di SQLite.

### Costo del journal e manutenzioni interrotte

Su Fedora con journalctl 262, il filtro dell’avvio corrente in testa
alla ricerca del minuto può comportare molte letture dei file del journal.
FSM passa il medesimo `_BOOT_ID` in fondo ai filtri di systemd e degli
eventi. Con identificativo non valido resta `-b`. Il confronto va fatto
sulla stessa finestra temporale con gli stessi campi, includendo i registri
ruotati. Verificare anche la continuità di `service.resource_scan`.

Il coordinatore memorizza il massimo ID di tutte le raccolte prima di
avviare il worker. Il recupero richiede comunque lo stesso ambito e una
riga più recente. Questo evita di scorrere tutte le esecuzioni del minuto.

Con log INFO il worker giornaliero scrive `daily_begin` e `daily_end`
con il nome della fase, la durata finale e l’eventuale esito della
preparazione. In caso di timeout, cercare in
`collector_runs.details_json` il campo `subprocess.stderr`, limitato a
1 000 caratteri. Un inizio senza fine indica l’ultima fase osservata.
Se la diagnostica è troncata o assente, la fase rimane incerta. In caso
di successo consultare le durate e i contatori in `resource_phases`.

## Procedura per agenti

1. **Prepara.** Apri `AGENTS.md` e `project-capsule.yaml` nella radice; verifica con `git status --short --branch` e `git rev-parse HEAD` quale sorgente stai leggendo.
2. **Esegui.** Per un allarme, risali da stato e timestamp al collector, intervallo e query SQLite che lo producono. Riproduci il campione con fixture per escludere cache e dati vecchi. Sul sistema conferma metrica, unità e sorgente in sola lettura. Per funzioni Chrome accerta il browser corretto e verifica il comportamento utente dopo il rilascio del componente richiesto.
3. **Valida.** Per una modifica esegui `mv-workflow plan --base origin/<ramo-canonico>` e `mv-workflow check --mapped --base origin/<ramo-canonico>` da quel worktree. Sostituisci `<ramo-canonico>` con il ramo indicato dal progetto. Se il piano segnala un percorso senza verifica, esegui il controllo pertinente definito nella capsula e registra il motivo della scelta. Per una regressione generale usa `mv-workflow check --select test_full`.
4. **Registra.** Registra SHA, comando, exit code e prova osservata. Usa `PASS_LOCAL` per i controlli riusciti su Fedora. Riporta a parte il riscontro operativo eventualmente richiesto e il punto esatto da cui riprendere in caso di blocco.

Riferimenti locali: [`docs/ai/PROJECT.md`](PROJECT.md), [`docs/ai/SCHEMA.md`](SCHEMA.md).
