# Qualità Internet del ThinkPad

## Consultazione

```bash
fedora-system-monitor internet
fedora-system-monitor internet --period 7d
fedora-system-monitor internet --period 30d
fedora-system-monitor internet --period 90d --incidents --limit 50
fedora-system-monitor internet --period 90d --json
fedora-system-monitor network --json
fedora-system-monitor dashboard
systemctl list-timers 'fedora-system-monitor-*'
```

Il comando `internet` accetta `24h`, `7d`, `30d` e `90d`. I periodi sono
mobili e gli istanti con suffisso Z sono UTC. Giorni e fasce usano il fuso
di FSM. Il JSON espone anche i dettagli per destinazione, le velocità
abituali e i percentili, il test alternativo, i motivi di rinvio e i contatori.
`--incidents --json` restituisce i soli episodi con le relative evidenze.
La vista in sola lettura può essere indietro fino al checkpoint del WAL.

- **Traffico** indica gli Mbps medi già utilizzati nell'intervallo dai
  contatori RX e TX di ciascuna interfaccia. Sommare tunnel e scheda fisica
  conterebbe due volte parte degli stessi dati.
- **Bitrate radio** è la velocità negoziata con l'access point, letta da
  `iw` con il segnale in dBm. Può cambiare tra ricezione e trasmissione.
- **Capacità HTTPS** indica il rendimento applicativo di un flusso TCP
  riscaldato, comprensivo della richiesta e della risposta. Può risentire
  di server, VPN, avvio TCP e concorrenza. Non garantisce il massimo di
  più flussi paralleli né la velocità contrattuale.
- **Disponibilità** riguarda solo gli intervalli osservati. Un campione
  senza risposte stima un intervallo offline. Una pausa del collector
  riduce la copertura. Inizio e fine reali possono cadere fra due sonde.
  La distribuzione della velocità riguarda il profilo attuale sul server
  primario. La disponibilità include tutti i percorsi osservati.

## Attivazione e ripristino

Per un'installazione esistente v8 precedente a questa funzione, usare il
checkout FSM pulito e lo SHA integrato e collaudato. La prova senza sudo
copia i file in una directory temporanea, convalida il TOML e SQLite in
memoria, scambia le copie e verifica il ritorno agli stessi contenuti.

```bash
cd /home/daniele/projects/fedora-system-monitor
REV=$(git rev-parse HEAD)
./scripts/deploy-internet-quality.py check "$REV"
sudo ./scripts/deploy-internet-quality.py install "$REV"
fedora-system-monitor internet --period 24h
```

L'aggiornamento iniziale applica alla copia installata le sole differenze
delle capsule coinvolte a partire dalla base Git `945505ba`. Verifica
schema v8 e indice in sola lettura. Conserva gli altri componenti,
le unità, la configurazione precedente e il database. Il cambio di
directory e di TOML avviene sotto i lock già usati dai worker.
In caso di errore di convalida i due scambi vengono annullati.
Il processo systemd già pianificato carica le modifiche al ciclo seguente.
Il file `.internet-quality-revision` conserva SHA e impronte del runtime.
`.source-revision` continua a identificare il pacchetto di partenza.
Il normale deploy completo di FSM resta la strada per futuri aggiornamenti.

In caso di rollback mettere in pausa soltanto il Push dedicato e lasciare
intatto lo storico. Il ripristino controlla le impronte e si ferma se nel
frattempo un altro operatore ha modificato i file.

```bash
cd /home/daniele/projects/fedora-system-monitor
REV=$(head -n 1 /usr/local/libexec/fedora-system-monitor/.internet-quality-revision)
sudo ./scripts/deploy-internet-quality.py rollback "$REV"
fedora-system-monitor status
```

Per la sola sospensione mettere `enabled = false` nella sezione
`[internet_quality]` e sospendere quel monitor Kuma. Per mantenere le
sonde leggere sospendendo esclusivamente i test impostare `monthly_gb = 0`.
Il valore di default per nuove installazioni è disattivato. In un runtime
già aggiornato si può abilitare la sezione seguente nel file
`/etc/fedora-system-monitor/config.toml`, senza duplicare tabelle.

```toml
[internet_quality]
enabled = true
telegram = true
kuma = true
```

Tutti i parametri e i valori iniziali sono nel
[TOML di distribuzione](../../config/fedora-system-monitor.toml).
Il permesso generale `collection.internet_check_enabled` resta necessario.

## Campioni e limiti

Il solo timer `fedora-system-monitor-fast.timer` avvia il ciclo al minuto
e, quando dovuto, il worker `five_minute`. La manutenzione può rinviare
il worker lento. Il timer orario del software e SMART rimane indipendente.

| Intervallo iniziale | Misure |
|---|---|
| 60 s | TCP 443 verso Cloudflare, Google e Quad9, ICMP su ciascuno e sul gateway fisico, profilo e rotte effettive |
| 300 s | Perdita e jitter su 5 serie da 6 pacchetti per destinazione, due risoluzioni DNS con il resolver di sistema, Wi-Fi, flussi per interfaccia, carico locale |
| 3.600 s | Una finestra UTC per il test primario, compresi server, ping TCP a riposo e sotto carico, byte, durata e qualità |
| Circa 300 s dopo un sospetto significativo | Una controprova indipendente, con tolleranza di 30 s sul ciclo e rinvio al primo passaggio disponibile entro 20 min |

Le frequenze sono multipli dei cicli base. Il test di capacità può solo
essere diradato. Le serie ICMP sono distribuite con 0,93 s fra pacchetti e
partenze sfalsate. In una prova controllata col tunnel attivo, raffiche
più strette avevano ottenuto 63 risposte su 90 contro 90 su 90 con questa
cadenza. La causa della differenza resta incerta. Il jitter è la media
delle differenze assolute fra RTT consecutivi nella serie, poi la mediana
tra serie e destinazioni. Il DNS usa `resolvectl --cache=no` per le sole
richieste di prova. Rimangono possibili cache a monte.

La firma del profilo include rete NetworkManager, gateway, interfaccia
fisica, rotte delle tre destinazioni e stato locale visibile di ExpressVPN.
Le nuove metriche conservano identificatori derivati, senza UUID o SSID
aggiuntivi. Una rotta `tun` indica un tunnel sul computer. Il client locale
può documentare una propria connessione. La VPN del router resta
`unverified`. Nessuna sonda richiede di spegnerla o cambiare route e DNS.

### Server e consumo

Sono usati i backend pubblici LibreSpeed
[FS IT-Systeme a Francoforte](https://speed.fs-it.systems/) e
[Sharktech ad Amsterdam](https://amsspeed.sharktech.net/), rispettivamente
ID 105 e 94 nell'[elenco pubblico](https://librespeed.org/backend-servers/servers.php)
verificato il 18 dicembre 2026. Si usano solo GET e POST del
[protocollo documentato](https://github.com/librespeed/speedtest-cli),
con TLS verificato, senza redirect, geolocalizzazione né invio dei risultati.
Il sito web ha una [propria informativa sulla telemetria](https://librespeed.org/?language=en).
Gli operatori dei server vedono l'IP di uscita, gli orari, il volume e lo
user agent e possono conservare log. I siti consultati non garantiscono
una quota automatica o continuità del servizio. Un rifiuto HTTP 401, 403 o
429 sospende quel server per almeno 24 ore. Verificare eventuali nuove
condizioni prima di aumentare la frequenza.

Il client integrato usa la libreria standard perché deve prenotare il
volume, conservare i parziali, controllare il percorso e segnalare
esattamente i campioni brevi. [M-Lab](https://www.measurementlab.net/develop/)
prevede dati pubblici. Gli [endpoint Cloudflare](https://developers.cloudflare.com/network-quality/reference/measurement-endpoints/)
richiedono un token. Non servono servizi a pagamento.

- Ogni direzione usa prima 1 MiB per dimensionare la richiesta utile.
  Massimo 72 MiB complessivi, 24 MiB per una verifica, timeout operativo
  19 s e nessun limite in Mbps. Il controllo finale comprende rotta e
  risposta HTTP. I trasferimenti troppo brevi (meno di 350 ms o quattro
  RTT), incompleti o interferiti restano visibili e fuori dalla baseline.
- Rinvio se la rete risulta a consumo o incerta, se il profilo è ignoto,
  se manca la connettività osservata o se il computer è sovraccarico.
  Il Wi-Fi indicato come illimitato risulta `no (guessed)` su NetworkManager.
  Traffico ≥5 Mbps in download o ≥2 Mbps in upload sulla scheda fisica
  nell'intervallo o nei circa 1,2 s di controllo impedisce il test.
  I dati dei processi si limitano al nome e alla variazione dei byte TCP
  quando osservabile. UDP, tunnel e sessioni brevi limitano l'attribuzione.
- Il lock e la prenotazione SQLite precedono il trasferimento. Un worker
  interrotto lascia la prenotazione prudenziale. Il conteggio distingue
  corpo HTTP trasferito, variazione RX+TX sulla scheda (può includere
  altro traffico) e consumo prudenziale, il maggiore fra tale variazione
  e 118% del corpo più 64 KiB. I parziali contano le letture e scritture
  completate, senza dedurre il volume ricevuto dal server dopo un errore.
- Obiettivo 72 GB decimali per mese UTC per contenere il carico della
  linea condivisa. La ripartizione considera i test rimanenti e riserva
  spazio per sonde e controprove. Con i valori iniziali le sonde leggere
  valgono circa 0,38 GB stimati in 31 giorni. Le sonde restano attive
  anche se il budget è esaurito. Non è un limite contabile sui byte
  fatturabili. La proiezione usa solo test ordinari riusciti a frequenza
  piena, escludendo le diagnosi straordinarie.

## Rilevamento e diagnosi

Su 14 giorni mobili FSM calcola mediana, MAD e percentili 10, 90 e 95
delle osservazioni valide per percorso e, per la capacità, server e
direzione. Le latenze usano riepiloghi orari. Minimo 24 valori, due
date e almeno 18 ore di estensione. Una fascia di quattro ore, e poi lo
stesso giorno della settimana, richiedono anche quattro date distinte
e lo stesso minimo. Con 14 giorni il confronto per giorno della settimana
rimane normalmente disabilitato. Un filtro a 8 MAD scalate è applicato
solo se conserva il minimo e almeno il 90% dei valori.
Si conservano anche i dati esclusi. Le vecchie misure a destinazione
singola non inizializzano il nuovo riferimento.

- Velocità inferiore del 40% o 70% alla mediana abituale, rispettivamente
  avviso o criticità. Il rientro richiede almeno il 70% dell'abituale.
  La verifica su un altro server è evidenza indipendente e non può
  chiudere un incidente del primo server.
- Ritardo oltre il doppio e oltre tre MAD sopra il riferimento, su almeno
  due destinazioni e per almeno tre osservazioni consecutive. Per il
  jitter e il DNS valgono anche soglie minime di 12 e 150 ms.
- Perdita superiore al 5% su almeno due destinazioni rispondenti e campione
  sufficiente (almeno 24 tentativi su due destinazioni con i valori iniziali).
  Una destinazione ICMP silenziosa resta nel dato grezzo. I guasti DNS
  richiedono due risoluzioni fallite con TCP funzionante.
- Tre interruzioni distinte in 30 minuti segnalano intermittenza. Un guasto
  continuo richiede circa tre minuti. Le altre condizioni richiedono due
  conferme. Il rientro usa due campioni sani della stessa metrica.
- Con almeno sei giornate sufficientemente coperte, confronta le mediane
  degli ultimi tre giorni completi con i precedenti. Uno scarto persistente
  di almeno il 20% e oltre il rumore storico può indicare uno spostamento
  o un peggioramento graduale. Il riferimento prima dell'incidente resta
  disponibile anche se la finestra successiva incorpora il degrado.

Un episodio conserva osservazioni, server, profilo, gravità, durata,
confidenza e azione suggerita. Un cambio di percorso chiude il confronto
senza dichiarare un recupero. Il segnale debole insieme a un gateway
instabile orienta verso il Wi-Fi. Un gateway sano con più destinazioni
lente orienta verso la rete a monte. Una VPN attiva non consente da sola
di distinguere il tunnel dalla congestione condominiale. Eventuali
controlli successivi sono solo osservazioni.

Il trasporto Telegram esistente segnala un episodio confermato dopo
l'apprendimento, con durata di circa cinque minuti o più, e il rientro
solo se l'apertura era stata consegnata. Nessun aggiornamento intermedio.
La pausa minima fra nuovi avvisi è di sei ore. Per il confronto da zero
la variazione percentuale viene dichiarata indefinita.

## Uptime Kuma

Un solo Push `ThinkPad Internet Quality` con chiave `internet_quality`,
normale, intervallo 240 s, due retry a 90 s, nessuna notifica Kuma
collegata. Prima di creare, controllare unicità nel servizio Oracle.
Su Kuma 3 usare una sessione amministrativa autenticata temporanea.
Lasciare il monitor in pausa fino a quando il produttore è disponibile.
Aggiungere soltanto la nuova voce `[push]` al TOML del consumer Bitwarden
`FEDORA_SYSTEM_MONITOR_KUMA_ENV`, campo `KUMA_TOML_BASE64`, con backup
protetto e controllo di revisione. Mantenere invariati gli altri valori.
Niente token in Git, argomenti o log. Chiudere la sessione amministrativa.

Un heartbeat fresco porta un marker `iq-` con l'istante del campione.
Il messaggio separa degrado, mancata misura di velocità e collector in
ritardo. L'assenza di push può dipendere anche da Oracle o dal trasporto.
Rileggere almeno due marker distinti da `heartbeat` nel DB Kuma sulla VM,
confrontandoli con i tempi FSM. Un HTTP 2xx da solo non prova la consegna.
Nessun heartbeat artificiale o messaggio di prova in produzione.

## SQLite e collaudo

Si usano `periodic_metrics`, `dedup_state`, `alerts` e gli indici v8.
I riepiloghi `internet.hour` vengono prodotti per profilo anche dopo una
ripresa, fino a sei ore per ciclo. Le configurazioni iniziali di retention
sono 14 giorni al minuto, 60 giorni per i dettagli e 365 giorni per
velocità e riepiloghi orari. Gli episodi chiusi restano per 730 giorni.
I valori giornalieri aggregati prima della pulizia sono permanenti.
Il primo intervallo incompleto oltre la retention grezza può avere
copertura inferiore. La copertura viene sempre esposta.

Una simulazione differenziale v8 di 7, 14 e 30 giorni per le tre cadenze
stima circa 77 MB in più nel primo anno, circa 955 MB senza pulizia.
Incidenze, rinvii frequenti, riuso delle pagine, WAL e copie di backup
possono cambiare l'occupazione fisica. È una stima del database principale.

```bash
PYTHONPATH=src PYTHONWARNINGS=error python3 -B -m unittest discover -s tests -p 'test_internet*.py' -q
mv-workflow plan --base origin/main
mv-workflow check --mapped --base origin/main
```

Per le verifiche di sorgente usare solo SQLite temporaneo e trasporti
simulati. Per il runtime osservare i cicli programmati. Il comando
`db-check` sul database reale ha effetti di scrittura.
