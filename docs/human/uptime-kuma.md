# Integrazione Uptime Kuma

## Qualità Internet del ThinkPad

Il produttore opzionale usa soltanto la chiave `internet_quality` nel TOML
di FSM in 1Password. Il monitor Push ha stato normale, intervallo 240 s,
due tentativi a 90 s e nessun canale Telegram collegato direttamente.
La procedura per Kuma 3, la distinzione tra dato mancante e degrado
e la verifica dei marker sono nella [guida operativa](internet-quality.md#uptime-kuma).
Il comando storico di configurazione globale non va usato per aggiornare
questa singola destinazione.

Restano presenti cinque Push Monitor aggregati per il quadro generale:

| ID | Monitor | Heartbeat | Copertura |
|---:|---|---:|---|
| 39 | Fedora Host | 180 s | CPU, memoria, swap, temperature, kernel, OOM |
| 40 | Fedora Storage | 480 s | filesystem, SMART, I/O, mount, dispositivi |
| 41 | Fedora Network | 180 s | Internet, gateway, Wi-Fi, VPN, NetworkManager |
| 42 | Fedora Services | 180 s | unità failed, restart e restart loop, incluse le unità persistenti dei progetti Fedora |
| 43 | Fedora Software | 5400 s | aggiornamenti, transazioni e inventari |

Ogni monitor ha timeout 48 secondi, retry coerente con la frequenza, massimo due
retry e nessun reinvio periodico dello stesso stato. Gli alert sono aggregati per
categoria: una transizione apre `DOWN`, la recovery invia una sola transizione
`UP`, mentre gli heartbeat rappresentano lo stato complessivo corrente.

`Fedora Services` aggrega gli errori di esecuzione e i problemi di disponibilità.
Le soglie di CPU, memoria e I/O, comprese le risorse consumate dai job conclusi,
generano avvisi nello storico Fedora e restano disponibili nel triage delle risorse.
In aggiunta, ogni servizio
personalizzato registrato come operativo può avere un Push Monitor indipendente
`Fedora Service · <systemd identity>`. Gli endpoint sono identificati da una
chiave deterministica `service_<slug>_<hash>`; il token resta esclusivamente nel
file credenziali protetto e non compare in Git, MegaVault o log.

Il runtime legge gli stessi campioni `service.active` del collector systemd e
invia heartbeat solo ai monitor individuali effettivamente presenti nel file
credenziali. Un daemon è UP solo se il campione è fresco, non è in restart loop e
risulta attivo; un oneshot terminato con successo può essere UP anche quando
`ActiveState=inactive`. Per timer/oneshot con SLA temporale, il provisioning live
deve inoltre verificare la freschezza dell'ultima run rispetto alla relativa
schedulazione.

La freschezza ChatGPT → Prompt History è un failure domain distinto dal timer
`prompt-history-sync.service`. Il monitor
`Fedora Data Freshness · ChatGPT → Prompt History` usa il ciclo minuto già
esistente e diventa UP soltanto quando un audit completo di ChatGPTExporter è
entro la finestra consumer di 2.400 secondi, una run consumer riuscita è
successiva all'audit e il database derivato contiene almeno tutti i file
validati. L'età dell'ultimo messaggio non è un segnale di guasto: in assenza di
un audit producer recente il risultato è `UNKNOWN`, mai un falso OK.

Il tooling espone anche i path canonici non segreti usati per le operazioni
amministrative dirette sul runtime Oracle:

```bash
fedora-system-monitor kuma-runtime --json
```

Il descriptor restituisce:
- helper SSH canonico: `~/projects/vm_oracle/scripts/oracle_ssh.sh`;
- directory Docker Compose: `/opt/uptime-kuma`;
- DB live: `/opt/uptime-kuma/data/kuma.db`;
- template backup: `/opt/uptime-kuma/data/kuma.db.backup-<UTC_TIMESTAMP>`.

Questi valori non contengono token o credenziali. Per una modifica DB diretta:
eseguire prima un backup SQLite verificabile, fermare Kuma quando la modifica lo
richiede, applicare una sola transazione mirata, riavviare e fare readback
autorevole. Non indovinare path alternativi.

Il comando amministrativo supporta il provisioning esplicito dei servizi senza
inserire token nelle unità:

```bash
sudo fedora-system-monitor kuma-configure \
  --base-url https://kuma.example.invalid \
  --service-unit example.service \
  --service-unit user:example-user.service \
  --prompt-history-freshness
```

La lista passata deve rappresentare l'insieme che si vuole provisionare in quella
riconciliazione. Sul runtime reale è ammessa anche la riconciliazione transazionale
diretta del DB Kuma: backup consistente, modifica con Kuma fermo quando richiesto,
riavvio e readback autorevole sono parte dell'acceptance.

Per impostazione predefinita FSM richiede a `op-credential` il solo campo
`KUMA_TOML_BASE64` del profilo `FEDORA_SYSTEM_MONITOR_KUMA_ENV`.
Il vecchio percorso nella configurazione indica questo profilo. Se il lettore
fallisce, il monitor non riprova dal vecchio file. I file nativi di systemd
e i percorsi personalizzati espliciti restano validi con permessi privati.
Gli URL restano fuori da log, documenti e Git. I push non usano cookie
o credenziali amministrative Kuma.

### Capture C2 storico (ritirato; non riattivare)

Questo bridge C2 è dismesso e mascherato. Il sostituto Kuma → Pn attivo è documentato in [kuma-pn-monitor.md](kuma-pn-monitor.md).

Il bridge locale legge in sola lettura i nuovi record `heartbeat` dal DB Kuma
Oracle usando l'helper SSH canonico. Non usa la UI, cookie o API di
amministrazione. Ogni record DOWN di un monitor attivo apre un solo incident
nella C2 Inbox tramite `codex-roadmap/tools/c2_issue_capture.py`, conservando
ID/nome monitor, timestamp e `heartbeat.msg`. Una chiave idempotente basata sul
record Kuma rende sicuro il retry dopo errori o riavvii.

Lo stato e il cursore dei record sono conservati in
`~/.local/state/fedora-system-monitor-kuma-c2-bridge/state.sqlite3`. I DOWN
ripetuti restano nello stesso incidente; solo un heartbeat UP chiude l'outage,
dopo il quale un nuovo DOWN apre una nuova voce. PENDING non chiude un outage
ancora attivo. Il timer utente controlla i nuovi heartbeat ogni 30 secondi.

Usa il nome host presente nella configurazione privata. Mantieni il servizio
interno su loopback e controlla separatamente le regole del reverse proxy.
Non riportare l’indirizzo dell’installazione nei log o negli esempi.

## Control plane unico cross-repository

Questa integrazione e' il controller canonico di Uptime Kuma per i runtime Fedora.
I repository applicativi non devono possedere monitor, naming, provisioning o token
Kuma quando lo stesso failure domain e' osservabile qui.

Il piano globale vive in `MegaVault/megavault.sqlite:monitoring_targets` e viene
riconciliato con il DB Kuma live. Ogni target e' classificato come daemon,
job schedulato con freshness, probe HTTP, job event-driven, manuale o escluso.
I repository di soli dati vengono collegati al producer che li aggiorna invece
di ricevere un monitor duplicato.

Per i timer/oneshot il collector usa `services.freshness_seconds`: un ultimo
`Result=success` non basta. Il monitor resta UP solo se la run conclusa e'
ancora entro la finestra configurata; un timer fermo diventa quindi visibile
anche quando la service e' semplicemente `inactive/dead` con l'ultimo risultato
storicamente positivo.

Su Fedora, `user:github-autosync.service` ha cadenza oraria e richiede un
successo negli ultimi 4.500 secondi. Il margine di 15 minuti copre
l'avvio e il completamento. Un errore esplicito resta visibile subito.
Il watchdog locale non rinnova la freschezza. Il campionamento e il push
Kuma del monitor restano al minuto.

Per il passaggio aggiornare prima la sola soglia nel TOML attivo, che
l'installer conserva, poi verificare `config-check` e una nuova metrica
`service.active` prima di diradare il timer. Verificare su più cicli l'età
dell'ultimo successo, il risultato dell'unità e gli heartbeat persistiti in
Kuma, anche oltre i precedenti 300 secondi. Per il ripristino tornare prima
alla cadenza breve e attendere un successo recente prima di ripristinare
la vecchia soglia.

Le integrazioni Kuma repo-specifiche preesistenti sono compatibilita' di migrazione,
non la destinazione finale. Il cutover corretto e':
1. provisionare il target centrale;
2. produrre un heartbeat/probe reale;
3. fare readback dal DB Kuma autorevole;
4. solo allora rimuovere il vecchio producer/token/monitor duplicato dal repo
   applicativo e dalla configurazione live.

Per runtime remoti, un probe nativo Kuma (ad esempio HTTP per Datasette) puo'
essere il producer migliore; resta comunque registrato nello stesso inventario,
con mapping al progetto e un'unica policy di naming/provisioning/readback.

## Import giornaliero Workflowy su Fedora

Fedora esegue l'import. Il probe Oracle conserva il monitor esistente e
controlla la ricevuta di Fedora ogni minuto. Il timer Oracle dell'import
rimane disattivato. La finestra di validità resta di 36 ore.

Il produttore legge l'ultima esecuzione in `workflowy_import_runs` e
confronta il risultato dell'unità utente con la copia JSON e il calendario
pubblicato. Solo dopo un import riuscito e la conferma del calendario
trasmette `ok <secondi Unix di finished_at>` tramite il trasporto SSH del
feed. Se l'import fallisce, anche prima dell'apertura di SQLite, trasmette
`failed`. Un calendario vuoto è ammesso. Ripetere l'invio dello stesso
calendario conserva l'orario originale dell'import.

Il ricevitore installa atomicamente `fedora-workflowy-import.receipt`
accanto a `state.json` del probe. Il file contiene una sola riga ASCII
terminata da LF, ha modo 0600 e appartiene all'utente del probe. Una
ricevuta assente, non valida, futura, scaduta o negativa tiene il controllo
in errore. I dati dei nodi e le credenziali rimangono fuori dalla ricevuta.

Per il passaggio, verificare prima il produttore e la ricezione, poi
attivare il lettore prima della configurazione `job_receipt`. Confrontare
due cicli del probe con i record salvati da Kuma, usando il loro `run_id`.
Per annullare il passaggio ripristinare prima la configurazione precedente
e poi il lettore. Conservare le copie e tenere spento il vecchio import.

## Sospendere localmente gli invii a monitor già in pausa

Fedora continua a controllare i servizi, registrare i dati e generare gli
avvisi locali. La lista `kuma_paused_monitors` nella sezione
`[notifications]` di `/etc/fedora-system-monitor/config.toml` esclude
soltanto la richiesta HTTP per le destinazioni scelte. La lista predefinita
è vuota. Gli aggiornamenti conservano la configurazione locale.

Il 19 dicembre 2026 il responsabile di Oracle ha confermato nel database
di Kuma la pausa dei quattro monitor sotto e la corrispondenza delle loro
destinazioni. Prima di aggiungere o mantenere una voce dopo un cambio
di destinazione, verificare di nuovo entrambe le condizioni. Un errore
HTTP, anche ripetuto, non attiva alcuna esclusione.

| Nome ammesso | ID verificato | Invio interessato |
|---|---:|---|
| `discord_exporter` | 47 | Categoria Discord e relativo servizio `user:discord-exporter-crawl.service` |
| `espanso` | 52 | `user:espanso.service` |
| `duplicate_photos_detector_watch` | 62 | `user:duplicate-photos-detector-watch.service` |
| `prompt_history_chatgpt_freshness` | 74 | Freschezza dell’esportazione ChatGPT |

Esempio per questo host, con le quattro pause confermate

```toml
kuma_paused_monitors = [
  "discord_exporter", "espanso", "duplicate_photos_detector_watch",
  "prompt_history_chatgpt_freshness",
]
```

Il servizio Prompt History Sync (61) e GitHub Autosync (57) continuano a
inviare i propri risultati. Anche le categorie aggregate restano operative.
La selezione usa le chiavi esatte. Nomi sconosciuti o ripetuti rendono
invalida la configurazione. Il campo `paused_locally` nello stato di
integrazione mostra le scelte locali. Il resoconto dei giri ordinari riporta
`paused locally` con `attempted=false` e `delivered=false` per ogni invio
configurato escluso. Gli errori delle altre destinazioni restano visibili.

Per ripristinare un invio rimuovere il nome dalla lista prima di riattivare
il monitor remoto. Per ripristinarli tutti impostare `kuma_paused_monitors = []`.
Prima di tornare a un programma precedente che ignora questa opzione,
togliere la direttiva. Il raccoglitore rilegge il file a ogni esecuzione.
Per processi già residenti concordare l'eventuale riavvio del solo servizio
attivo con il responsabile di sistema. Verificare almeno due giri ordinari
e il riscontro dei monitor attivi con il responsabile di Kuma. Conservare
indirizzi e credenziali invariati ed evitare invii di prova.

## Gate di verifica end-to-end

Per future migrazioni di endpoint, proxy, tunnel, DNS o TLS, una risposta HTTP
`2xx` al push non è da sola una prova di consegna: proxy o edge possono
rispondere senza che il nuovo heartbeat raggiunga Uptime Kuma.

Prima di dichiarare PASS:

1. inviare dal percorso producer reale un probe con un nonce/correlation marker
   univoco nel messaggio, senza esporre il token dell'endpoint;
2. verificare nel DB live/backup recente o nel log autorevole di Kuma che sia
   arrivato proprio quel marker e che monitor/timestamp siano quelli attesi;
3. verificare almeno due cicli reali quando il task modifica scheduling,
   heartbeat o timeout;
4. mantenere il percorso legacy finché questo readback non passa;
5. non ripetere lo stesso probe fallito senza nuova evidenza o una modifica del
   livello sospetto.

Il codice runtime continua a trattare `2xx` come conferma di trasporto per il
singolo invio ordinario; il gate sopra è una regola di acceptance per cutover e
diagnostica, non un readback remoto ad ogni heartbeat.

Il 10 luglio 2026 sono stati verificati heartbeat reali su tutti i monitor e una
sequenza controllata Software `DOWN`/`UP`, entrambe accettate con HTTP 200. La
sessione Chrome usata solo per creare i monitor è poi scaduta e non è stata
salvata. Per modificare in futuro le definizioni serve una nuova sessione Kuma
autenticata; nessuna credenziale è richiesta per il funzionamento ordinario.

L'11 settembre 2026 il readback remoto SQLite di Kuma sulla VM Oracle ha
verificato direttamente i monitor 39-43 tutti `UP`. Due alert rimasti attivi da
un boot precedente sono stati recuperati senza alterare le soglie: l'OOM era
riferito a un altro `boot_id`, mentre il filesystem quasi pieno non era più
montato né osservato. Il browser/JWT non serve per la verifica runtime.

### Resoconti leggibili per i monitor dei servizi

`services.health_reports` può associare a una specifica unità un `path` JSON
e una `label`. Il producer aggiorna `observed_at` (Unix timestamp), `healthy`
(booleano) e `message` (testo senza credenziali o dati personali). Il controller
centrale usa il testo solo se recente: un resoconto mancante o scaduto resta
DOWN e un messaggio positivo non può nascondere un servizio guasto. Gli altri
monitor mantengono il comportamento esistente.

Per un servizio che ha già un proprio endpoint attivo, `standalone = true`
nella stessa tabella mantiene gli alert nello storico Fedora e li esclude
dal monitor aggregato Fedora Services. Il monitor dedicato continua a ricevere
lo stato dell'unità e il resoconto. La stessa regola si applica agli avvisi
dello scanner delle risorse. Per un report `user:` deve coincidere anche
l'UID dell'operatore configurato. I guasti dei servizi omonimi di altri
utenti restano visibili nel monitor aggregato.
