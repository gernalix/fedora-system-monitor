# Calendario timer Fedora

Apri **Calendario timer Fedora** nel menu delle applicazioni. A ogni apertura il
comando legge di nuovo i gestori systemd di sistema e del tuo utente e prepara
i sette giorni successivi. Non avvia i servizi, non scrive nella banca dati del
monitor e non richiede un server. Il browser apre un solo file locale privato.
Ricaricare la sola scheda torna all’ultima versione già generata.

## Controllare un orario

1. Cerca il timer per nome. La vista completa mostra il prossimo avvio noto
   di systemd, anche se cade oltre i sette giorni. Il nome apre le regole, le
   durate, le occorrenze per giorno e il controllo degli incroci.
2. Scegli una casella nella mappa per vedere gli avvii di quell’ora.
   **Tutte le ore** toglie la selezione. Le frecce spostano il cursore.
   Su schermi stretti seleziona la prima o la seconda metà del giorno.
3. In **Prova un orario** seleziona il timer che sposteresti per escludere
   la sua posizione attuale. Seleziona **Nuovo timer** per includerli tutti.
   Imposta giorno, ora locale anche al secondo, durata e ripetizione.
   Inizialmente la durata proposta per uno spostamento è il 95° percentile
   arrotondato per eccesso al secondo, quando misurabile.
4. **Verifica gli incroci** simula le partenze dal momento indicato fino alla
   fine della finestra mobile. Controlla tutti i timer attivi, indipendentemente
   dai filtri. Un incrocio è una possibile contemporaneità. I vincoli di
   scrittura e i blocchi dei servizi restano necessari. La simulazione non
   modifica alcun orario.

## Come interpretare i dati

- Il calendario combina `systemctl list-timers --all`, le unità caricate, i
  file installati e le proprietà dei due gestori. Distingue unità omonime.
  **Non attivi e alias** comprende anche unità mascherate e modelli. Un
  alias non rappresenta una seconda esecuzione. Un gestore inaccessibile è
  segnalato. La copertura è quella della sessione corrente e di sistema.
- Il prossimo scatto esposto da systemd considera sia l’orologio civile sia
  quello monotono. La tolleranza può posticiparlo. Il ritardo casuale già
  assegnato non si aggiunge di nuovo. Per le date successive le regole
  `OnCalendar` sono interpretate da `systemd-analyze calendar` sul PC. La
  finestra include tolleranza e ritardo. Riavvii, sospensioni, variazioni
  dell’orologio e partenze manuali possono modificare la sequenza.
- Con `OnUnitActiveSec` si stima un intervallo dall’avvio, tenendo conto
  anche dei servizi che durano più del periodo. Con `OnUnitInactiveSec`
  si somma la durata mediana all’intervallo dopo la fine. La previsione
  dipende dal servizio e può slittare a ogni ciclo. Se il margine stimato
  supera un ciclo, gli incroci di quella parte della sequenza sono segnalati
  separatamente. Una partenza legata solo all’avvio del PC, del gestore o del
  timer non diventa una ricorrenza. Le combinazioni non risolvibili hanno una
  spiegazione nella scheda.
- Il journal fornisce solo metadati dei gestori. Per ciascun servizio si
  uniscono inizio e fine dello stesso avvio, utente e sistema, con tempo
  monotono. Una unità `oneshot` include anche i passaggi successivi al
  comando principale. Per un servizio semplice si attende la disattivazione.
  La durata dell’ultimo giro completo può essere disponibile direttamente da
  systemd. Il campione include gli avvii manuali. Se esistono successi si
  usano quelli per mediana e 95° percentile. Con soli fallimenti si espone
  il limite. Nessuna durata è inventata.
- Fino a 128 giri per servizio. Si leggono 90 minuti di journal, estesi a
  26 ore con meno di otto giri e a sette giorni con meno di tre. Il limite
  per lettura è 18.000 righe. Le regole estremamente frequenti sono
  limitate a 10.240 date per espressione e 65.536 stime per intervallo.
  Le letture o proiezioni parziali sono segnalate.
- La mappa ordina le ore in cinque gruppi secondo le durate mediane sommate
  per tempo osservabile. Le ore alle estremità possono essere parziali.
  Il colore indica tempo di servizio previsto. Un minuto di attesa su rete
  vale quanto un minuto di lavoro per questa vista. Per la CPU usa il
  [rapporto sulle risorse](unit-resources.md).

## Comandi e rimozione

Dal checkout canonico come utente desktop, senza sudo, installa o controlla
i due collegamenti. Un collegamento preesistente diverso blocca l’operazione.

```bash
python3 -IBS scripts/install-timer-calendar.py install
python3 -IBS scripts/install-timer-calendar.py status
~/.local/bin/fsm-timer-calendar --open
```

Senza `--open` il comando genera la pagina e ne stampa il percorso.
Con `--json` scrive su standard output i metadati e le serie di scadenze
compresse. Il menu e il comando utente usano direttamente i sorgenti
canonici. La CLI di questa versione offre anche
`fedora-system-monitor timer-calendar --open` dopo l’aggiornamento del
pacchetto. Il comando utente non dipende dall’aggiornamento di sistema.

```bash
python3 -IBS scripts/install-timer-calendar.py remove
```

La rimozione toglie solo i collegamenti riconosciuti. Rimane l’ultima pagina
in `~/.cache/fedora-system-monitor/timer-calendar/calendario.html`. Puoi
eliminarla senza modificare la pianificazione. La pagina contiene nomi di
unità e orari privati. Non pubblicarla.
