# Troubleshooting

## Controlli iniziali

```bash
fedora-system-monitor status
fedora-system-monitor health
systemctl list-timers 'fedora-system-monitor-*' --all
systemctl status fedora-system-monitor-events.service
journalctl -u fedora-system-monitor-events.service --since today
```

## Un collector fallisce

```bash
fedora-system-monitor last-errors
systemctl show fedora-system-monitor-collect@fast.service -p Result -p ExecMainStatus
```

Un singolo comando mancante o in timeout non blocca gli altri collector. L’esito
può essere `partial`; il dettaglio resta in `collector_runs` ed `events`.

## Database

Per la diagnosi in sola lettura consulta l'esito della manutenzione
giornaliera in `collector_runs`. La verifica della copia e quella del
database attivo hanno esiti distinti. Il comando `db-check` registra la
configurazione nel database che apre. Per una prova usa soltanto una
[copia isolata](../ai/OPERATIONS.md#safe-runtime-verification).

Non copiare a caldo il file SQLite con `cp`: usare i backup online creati dal
collector giornaliero. La CLI utente usa snapshot immutabili brevi; durante una
scrittura concorrente può mostrare per pochi istanti l’ultimo checkpoint.

Il file fisico non si riduce dopo retention perché il monitor evita il full
`VACUUM`, che bloccherebbe gli eventi. Controllare la freelist e il riuso con
`sudo sqlite3 /var/lib/fedora-system-monitor/monitor.sqlite3 'PRAGMA freelist_count;'`.

## Alert obsoleto

Verificare prima la condizione reale, poi risolvere una chiave specifica:

```bash
sudo fedora-system-monitor alerts --resolve 'chiave-alert'
```

La riga storica viene conservata. Il collector delle risorse azzera il
conteggio precedente quando trova una chiusura registrata dopo l’ultima
osservazione dell’avviso. Nuove misure possono riaprire l’avviso secondo le
soglie e le finestre ordinarie. Kuma riceve lo stato aggregato al ciclo
successivo.

## Kuma

Per gli accessi a Kuma e Telegram segui [1Password in MegaVault][accessi].
Per verificare gli invii usa gli esiti delle raccolte già concluse e l'ora
dell'ultimo segnale ricevuto. Distingui i controlli in pausa da quelli
attivi. Mantieni privati gli indirizzi di invio.

Un monitor rosso con `delivered: true` non è un timeout: controllare prima
`fedora-system-monitor health`. Il push rappresenta gli alert attivi reali. Gli
stati DNF `Started` sono transitori e non devono essere risolti manualmente.

Per Host rosso controllare prima `swap.used_percent`: un valore sopra soglia
warning mantiene correttamente `Fedora Host` in `DOWN`. Per Storage rosso,
verificare sia percentuale libera sia byte liberi: 200 GB possono essere ancora
sotto soglia su un disco da più TiB. Gli alert `unsafe_device_removal` vengono
riconciliati automaticamente quando un collector sano conferma che il mount point
registrato è di nuovo presente.

## Telegram spazio libero

Lo stato cumulativo è nel database esistente
`/var/lib/fedora-system-monitor/monitor.sqlite3`, tabella `dedup_state`,
namespace `notification`. Non cancellare le chiavi `filesystem-free:*`: farlo
reinizializza silenziosamente le baseline.

Per gli accessi segui [1Password in MegaVault][accessi]. Il monitor usa
il modulo condiviso `telegram_notify`. Non ricreare il precedente file
predefinito. Conserva le eventuali sorgenti configurate esplicitamente.

1. Per una verifica senza invii, consulta in sola lettura le ultime
   righe `five_minute` di `collector_runs`, ordinate per `started_at_utc`.
   Il ciclo `fast` esegue anche questi controlli. Avviare `collect` a mano
   può aggiornare i dati e inviare avvisi.
2. Controlla solo `telegram_free_space` in `details_json`. Un elenco vuoto
   non prova una consegna. Per ogni tentativo distingui `sent` (inviato),
   `grouped` (raggruppato), `suppressed` (omesso secondo le regole) ed
   errore. L'esito generale della raccolta può essere positivo anche se
   l'invio è fallito.
3. In caso di errore il riferimento precedente rimane valido. Controlla
   il giro successivo. Se manca l'identità del filesystem, non attribuire
   il nuovo esito al singolo disco. Un filesystem smontato conserva il
   suo riferimento.

[accessi]: https://github.com/gernalix/MegaVault/blob/master/ai/MEGAVAULT_PROTOCOL.md#ingresso-operativo-per-ogni-login

## Dashboard e Prometheus

```bash
fedora-system-monitor dashboard
fedora-system-monitor trends
sudo systemctl start fedora-system-monitor-prometheus.service
curl -f http://127.0.0.1:9109/metrics
```

L’unità Prometheus è intenzionalmente disabilitata per default.

## Sensori o SMART assenti

L’assenza di sensori o strumenti è tollerata. SMART dettagliato è giornaliero e
la lettura oraria evita di svegliare dischi meccanici inattivi. Non eseguire
`sensors-detect` in modo automatico o invasivo.

## Allarme filesystem in sola lettura dopo una riconnessione

Il collector a cinque minuti riconcilia entrambi gli allarmi kernel storici
solo se il registro dello stesso avvio associa l’incidente al successivo
smontaggio ext4 con UUID e registra poi un mount dello stesso UUID in r/w.
Anche la tabella dei mount corrente deve confermare che quell’UUID è
scrivibile. Un nome sdX riutilizzato, il disco assente o un registro silenzioso
non bastano. La storia dell’incidente resta conservata; il recupero dello
stato di mount non certifica l’integrità di tutti i dati o del backup.

## Escludere VEEAMRE dagli allarmi

In `[storage]`, `ignore_alert_mountpoints = ["/run/media/daniele/VEEAMRE"]`
esclude gli allarmi attribuibili a quel punto di mount, sia periodici sia
da eventi. Gli eventi e le metriche restano conservati. Gli allarmi già
attivi vengono chiusi con motivo `configured_mountpoint_exclusion`. Il
valore predefinito è vuoto; gli altri dischi e gli errori kernel senza
un’attribuzione certa al punto escluso conservano le proprie segnalazioni.
La riconciliazione delle rimozioni non sicure richiede un mount esatto:
un filesystem padre restituito da `findmnt --target` non prova il recupero.
