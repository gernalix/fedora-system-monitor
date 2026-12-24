# Fedora System Monitor

Il servizio monitora Fedora anche dopo logout e riavvio. Non richiede terminali,
Android Studio, sessioni grafiche o container. Usa timer systemd per i campioni e
fonti native per gli eventi, mantenendo la cronologia in SQLite.

Versione installata: `1.3.1`. L’ultimo
[report tecnico](../ai/REPORT_418732.md) documenta il monitoraggio Telegram
cumulativo dello spazio libero; l’[audit Fedora 44](audit-962417.md) copre
pressione memoria, SMART, batteria e Btrfs.

## Stato e consultazione

```bash
fedora-system-monitor status
fedora-system-monitor health
fedora-system-monitor alerts
fedora-system-monitor events --since-hours 24
fedora-system-monitor metrics --limit 50
fedora-system-monitor disks
fedora-system-monitor network
fedora-system-monitor software
fedora-system-monitor services
fedora-system-monitor last-errors
fedora-system-monitor daily-summary
fedora-system-monitor dashboard
fedora-system-monitor timeline --since-hours 24
fedora-system-monitor trends
fedora-system-monitor service-history --since-days 7
```

Aggiungere `--json` produce output per automazione. `export` supporta `json`,
`csv` e `text` con limiti espliciti.

## Frequenze

Il timer rapido si attiva ogni minuto e accorpa il lavoro dovuto a 5 e 15 minuti.
Nel journal del timer giornaliero FSM riporta lo stato del riepilogo, i conteggi
di serie e gruppi di eventi, gli esiti della manutenzione e gli eventuali
errori. SQLite conserva il riepilogo integrale nella tabella `summaries`.
La CLI interattiva e l’output esplicito `--json` mantengono il dettaglio.

Una copia giornaliera nuova compare con il nome definitivo solo dopo il
controllo completo. Per una copia grande su un disco meccanico separato,
il monitor può rileggerla in ordine e provarne il ripristino sul disco
del PC. Serve temporaneamente lo spazio di una copia in più. Il monitor
controlla i dati ripristinati e li confronta byte per byte con la copia
prima di eliminare il file temporaneo. Se manca spazio per iniziare la
prova, esegue il controllo completo direttamente sulla copia.

La manutenzione controlla anche il database in uso. Se viene interrotta
o manca la prova dei controlli,
il servizio segnala un errore e mantiene la data dell’ultimo successo.
Gli avvisi su un inventario incompleto restano distinti. Le copie già
presenti vanno valutate insieme alla ricevuta del giorno corrispondente.
La [guida operativa](../ai/OPERATIONS.md#lettura-della-copia-giornaliera-su-supporto-rotazionale)
spiega come distinguere il controllo completo da quello rapido.

Esistono inoltre timer orario, giornaliero alle 03:15 e settimanale domenica alle
04:15, con tolleranza e ritardo casuale. Le modifiche alle directory software
sono event-driven tramite una path unit.

## Monitoraggio ventole (sola lettura)

Ogni minuto FSM legge i tachimetri `fan*_input` da hwmon, senza cambiare PWM,
curve o firmware. `fedora-system-monitor metrics --name fan.rpm --limit 30`
mostra RPM, temperatura CPU massima rilevata, load average a un minuto,
canale fisico e picco RPM osservato. Il dashboard li include nelle temperature.
Canali distinti possono rappresentare lo stesso motore; non si deducono né
numero di ventole né velocità massima nominale dalle letture.

Un canale viene considerato verificato solo dopo un RPM positivo. Un nuovo
canale a zero (ad esempio ACPI) rimane informativo. Per un canale verificato:

- CPU almeno 90 °C e RPM inferiori a 500 per 180 secondi: warning.
- CPU almeno 95 °C e zero RPM per 120 secondi: critical.
- Canale assente/non leggibile per 180 secondi: warning; RPM NULL, non zero.

Le soglie termiche seguono la configurazione CPU esistente. Il recupero usa
l'isteresi termica esistente e 600 RPM per il warning; dati termici mancanti
non costituiscono un recupero. Salti di campionamento oltre 150 secondi,
riavvii o passaggi da lettura assente a presente azzerano la durata pendente.
La temperatura elevata in presenza di RPM vicini al picco *osservato* è
contesto diagnostico; non apre un secondo allarme termico. Gli allarmi fan
usano l'aggregazione Host/Kuma esistente. Nessun timer o dipendenza aggiuntivi.
La retention dei campioni è quella al minuto (14 giorni nella configurazione
attuale); non è un archivio RPM pluriennale. Il monitor non diagnostica da solo
polvere, pasta termica o una ventola mai osservata in rotazione.

## Identità dei sensori di temperatura

Chip ed etichetta possono essere uguali su più dispositivi, per esempio sui
due moduli RAM. Il collettore distingue il percorso fisico sysfs e il canale,
così registra entrambe le temperature e i relativi allarmi. Gli alias dello
stesso canale fisico vengono invece letti una sola volta.

La prima identità osservata mantiene la serie storica `chip:etichetta`; le
altre ricevono un suffisso fisico. L'associazione è conservata nello stato
SQLite già esistente e non cambia quando gli indici `hwmon` si riordinano o
il primo sensore scompare temporaneamente. I dettagli includono `sensor_id`
e `channel`. Le vecchie righe prive di questi dati restano invariate e non
dimostrano quale modulo fosse stato letto quando le etichette coincidevano.

Ogni cinque minuti il collector filesystem già esistente controlla tutti i
filesystem locali reali montati. Quando lo spazio libero differisce di almeno
1 GiB dall’ultima notifica consegnata, invia:

`💾 <mount point>: libero <valore>; variazione <+/-delta>`

Le variazioni più piccole si accumulano. Il primo campione è silenzioso, gli
smontaggi non cancellano lo stato e un rimontaggio con percorso diverso mantiene
il riferimento tramite UUID. `tmpfs`, filesystem virtuali, overlay e immagini
compresse non sono monitorati.

## Configurazione

Modificare `/etc/fedora-system-monitor/config.toml`, poi eseguire:

```bash
fedora-system-monitor config-check
sudo fedora-system-monitor collect minute
```

Per aggiungere un disco atteso, usare per esempio
`expected_devices = [{ label = "Ventoy", required = true }]` nella sezione
`storage`.
Per un servizio, usare `services.essential` o `services.secondary`. Per cambiare
una soglia, modificare la tabella `thresholds` corrispondente. Il file di
distribuzione è `/etc/fedora-system-monitor/config.toml.distribution`.

La percentuale di zram è diagnostica: un alert memoria richiede evidenza da
MemAvailable, PSI, attività swap/reclaim oppure OOM. Un disco rotazionale in
standby non viene risvegliato per SMART.

Per gli avvisi Telegram il monitor usa `telegram_notify`. Il modulo condiviso
gestisce la lettura da 1Password e le regole di invio. Restano validi i file
protetti configurati esplicitamente e le credenziali fornite da systemd.
Token e identificativi della chat restano fuori dalla configurazione del progetto.
L’invio usa il helper condiviso `telegram_notify.py` tramite il pacchetto
`telegram_notify`; il monitor non implementa una seconda chiamata HTTP Telegram.
Gli avvisi sullo spazio libero passano da `telegram_notify.send_alert`, con una
chiave stabile per filesystem e priorità `warning` quando lo spazio diminuisce.
Una soppressione della policy aggiorna il riferimento senza dichiarare una
consegna né riproporre la stessa osservazione. Il pacchetto condiviso deve esporre
`send_alert`: con una versione precedente il risultato è
`shared alert policy unavailable`, senza invio diretto alternativo. L'aggiornamento
del pacchetto installato resta un'operazione separata.

## Installazione e aggiornamento

```bash
sudo ./scripts/install.sh
```

L’installer crea prima un backup online, verifica le unità, aggiorna il runtime
in modo atomico, esegue il backfill idempotente e riavvia i componenti. Per
disinstallare preservando i dati:

```bash
sudo ./scripts/uninstall.sh
```

`--purge-data` elimina anche configurazione e database ed è intenzionalmente
distruttivo.

## Privacy e sicurezza

Non vengono raccolti contenuto di rete, URL, argomenti dei processi o contenuto
dei file personali. I processi top contengono solo nome, PID, CPU, RAM, utente e
cgroup. Le unità sono hardenizzate e scrivono solo nelle directory di stato. Gli
endpoint Kuma sono leggibili solo da root.

Per dettagli tecnici vedere [Kuma](uptime-kuma.md),
[troubleshooting](troubleshooting.md) e il [registro incidenti](INCIDENT_REGISTRY.md).

## Prometheus opzionale

L’endpoint non richiede pacchetti Prometheus e resta disabilitato per default:

```bash
sudo systemctl start fedora-system-monitor-prometheus.service
curl http://127.0.0.1:9109/metrics
```

Lo [storico per-processo CPU/RAM/I/O](process-history.md) include tutti i PID
campionabili ogni minuto, con query correnti, dettagliate e aggregate orarie.

Il [recupero risorse interattivo](resource-rescue.md) aggiunge preavvisi PSI,
scelte confermate sulle app dell'utente e un pannello Chrome con limiti per-tab espliciti.

### Spazio libero e presenza dei dischi esterni

S4 può essere scollegato. Quando è montato, il monitor applica le soglie
standard di spazio libero del 20%, 10% e 5%. Dopo un avviso sotto il 20%,
il rientro richiede almeno il 22% libero. Restano attivi i controlli sugli
errori I/O, sullo stato di sola lettura e su SMART.

Dopo una formattazione, verifica con
`findmnt -no SOURCE,FSTYPE,UUID --mountpoint /mnt/Seagate4TB` l’UUID del
filesystem ext4 montato. In `/etc/fedora-system-monitor/config.toml`, nella
sezione `[storage]`, registra il volume in `expected_devices` con
`{ uuid = "<UUID ext4>", required = false }`. Conserva gli altri dispositivi.
Rimuovi le voci del vecchio volume da `capacity_alert_exempt_uuids` e
`capacity_overrides`. L’UUID del contenitore LUKS identifica un altro livello.
Convalida con `sudo fedora-system-monitor config-check` e controlla i campioni
del ciclo successivo. Gli identificatori del singolo host restano locali.

### Private GNOME notification history

On GNOME Shell 51, run scripts/install-desktop-notifications.sh as the desktop
user after deploying the FSM runtime (schema v8). A new local extension may only
be discovered after logging out and back in. The banner expires after five
seconds without changing its urgency; non-transient messages stay in GNOME's
notification center according to native policy.

Notifications that enter GNOME Shell's Source pipeline are captured (including
internal Shell notifications), as received/updated/dismissed lifecycle events.
The extension writes private atomic JSON records into the root-owned, desktop
group-writable FSM inbox. The existing minute collector imports a bounded batch
into desktop_notifications; it removes a file only after SQLite commit.
Retries do not duplicate records. The table has no age retention and is not part
of the context-index export or Telegram notifications. It contains sensitive
text; keep the database and backups private. Images/actions and notifications
never admitted to the Shell are not recorded; extremely long text is bounded
and flagged. Old notifications before activation are not retrospectively
available. Disable the extension to stop capture and restore native banner
behavior. Existing history is preserved.

Before migrating an existing v7 live database, create and verify an online
SQLite backup using the existing FSM Database.backup API. The migration itself
is additive and transactional; it does not rewrite existing tables.

## Installazione e dati privati

Al primo avvio dell’installatore usa `sudo ./scripts/install.sh` dall’account
dell’operatore oppure specifica `--operator NOME`. L’account deve avere una
home propria e un gruppo di lettura privato. Negli aggiornamenti prevale il
campo `monitor.operator_user` nella configurazione locale. I modelli in
`systemd/` richiedono il rendering effettuato dagli script di installazione.
Non copiarli direttamente. Per la correlazione con ActivityWatch consulta
[l’indice locale](context-index.md).

I controlli del backup su disco usano un identificativo conservato solo in
`/var/lib/fedora-system-monitor/private/private-settings.sqlite`, di proprietà
di root. L’installatore e l’aggiornamento del runtime leggono l’eventuale
assegnazione dal modulo precedente senza eseguirlo. Verificano la nuova
copia e rifiutano di sovrascrivere un’assegnazione differente. Per la prima
configurazione di un controllo già autorizzato passa l’identificativo su
standard input al modulo `device_settings.py --initialize-from-stdin` come
root, fuori da log e cronologie dei comandi. Se l’assegnazione manca o è
illeggibile, il controllo non può dichiarare il backup riuscito. Password
e token restano in 1Password.
