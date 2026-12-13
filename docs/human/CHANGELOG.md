# Changelog

## 2026-12-13 · Fedora Host

- Dopo un cambio di processo, il monitor controlla che GNOME Shell sia stabile
  da almeno cinque minuti e risponda nella sessione Wayland attiva. Un nuovo
  guasto durante il controllo tiene aperto l’allarme. La cronologia resta intatta.
- Quando un sensore rientra, Kuma evita di ripetere come nuovi guasti gli avvisi
  di Host già segnalati. Le nuove anomalie e gli aumenti di gravità restano visibili.

## 1.4.0 - 2026-09-19

- Aggiunto watchdog di `gnome-shell`: una scomparsa o sostituzione del PID mentre
  la sessione Wayland resta attiva genera un incidente grafico con `incident_id`
  univoco.
- Esteso il follower journal a GNOME Shell e al relativo user unit, con
  classificazione separata di assertion, coredump del compositor, fault AMDGPU e
  takeover `fbcon`.
- Ogni incidente grafico salva una scatola nera JSON limitata con versioni dello
  stack grafico, processi senza command line, stato memoria, coredump recenti,
  estensioni GNOME abilitate, servizi utente, journal grafico e stato DRM sysfs.
- ActivityWatch viene correlato automaticamente agli incidenti per 10 minuti
  attorno all'evento; conserva sequenza recente di finestre/tab, mix applicazioni,
  conteggio tab e gap separati per watcher senza salvare URL completi.
- Configurato `systemd-coredump` con storage esterno compresso e limiti di
  spazio, così un futuro crash di GNOME Shell mantiene il core reale fuori dal
  database del monitor.

Timeline: `2026-09-19|fedora-system-monitor|feature|P1|GNOME compositor black box|IMPLEMENTED|incident:593872`.


## 1.3.1 - 2026-07-26

- Corretto `smart_check_failed` falso su NVMe interno e Samsung T7 concedendo
  `CAP_SYS_ADMIN` e `CAP_SYS_RAWIO` solo ai collector `hourly` e `daily`.
- Aggiunta diagnostica SMART strutturata e limitata: comando controllato, exit
  status, messaggi, protocollo, modalità bridge e classe del fallimento.
- I dispositivi assenti o non compatibili vengono saltati senza nascondere
  guasti SMART reali o regressioni di permessi.
- I bridge USB-NVMe `snt*` non interrogano più l’error log che può bloccare
  ASMedia; salute, attributi e self-test log restano monitorati.
- Verificati 110 test, 18 self-check, SQLite, systemd, udev e collector reali
  `hourly`/`daily`; zero nuovi eventi SMART falsi.

Timeline: `2026-07-26|fedora-system-monitor|bugfix|P1|SMART USB NVMe|PASS CON WARNING|activity:482731`.

## 1.3.0 - 2026-07-26

- Esteso il collector filesystem esistente con notifiche Telegram per variazioni
  cumulative di spazio libero pari ad almeno 1 GiB, in aumento o diminuzione.
- Persistite nel database esistente le baseline dell’ultima notifica consegnata,
  identificate per UUID con fallback stabile e resistenti a restart, smontaggi e
  variazioni del mount point.
- Riutilizzata senza modifiche la configurazione Telegram privata già presente.
- Riutilizzato il helper condiviso `telegram_notify.py` tramite il pacchetto
  `telegram_notify`, senza implementare un secondo client Bot API.
- Esclusi esplicitamente `tmpfs`, `devtmpfs`, `overlay`, `squashfs`, `erofs` e
  gli altri filesystem virtuali già filtrati.
- Preservati timer, servizio, allarmi critici e integrazione Uptime Kuma.
- Verificati 107 test, 18 self-check live, SQLite, systemd, udev, primo avvio
  silenzioso e assenza di duplicati; consegnato un messaggio reale marcato TEST
  su richiesta dell’utente.

Timeline: `2026-07-26|fedora-system-monitor|feature|P1|Delta spazio Telegram|PASS|activity:418732`.

## 1.2.0 - 2026-07-18

- Sostituito l’alert sulla percentuale zram con una valutazione composta di
  MemAvailable, PSI, swap rate, reclaim e OOM; la compressione resta visibile.
- Estesi SMART, batteria e Btrfs nel monitor esistente, senza risvegliare gli HDD.
- Corretti compatibilità Btrfs Fedora e handling della cache Flatpak assente.
- Aggiunta migrazione trasparente delle vecchie chiavi soglia swap.
- Verificati 100 test automatici, 18 self-check, SQLite, systemd, udev e collector
  reali `minute` e `daily`; entrambi con esito `ok`.

Timeline: `2026-07-18|fedora-system-monitor|audit|P1|Fedora 44 host|PASS|activity:962417`.

## 1.1.1 - 2026-07-14

- Verificata la causa reale di Fedora Host: swap warning attivo, non alert stale.
- Verificata la causa reale di Fedora Storage: Seagate al 5,2273% libero, ancora sotto soglia critical.
- Corretta la stalezza delle righe alert metriche attive: ora valore, messaggio e last_seen vengono aggiornati senza notifiche duplicate.
- Corretta la recovery di `unsafe_device_removal` quando il mount point registrato risulta di nuovo presente.
- Eseguito readback SQLite remoto di Kuma sulla VM Oracle; monitor 39-43 attivi e heartbeat ricevuti.
- Verificati 93 test automatici.

Timeline: `2026-07-14|fedora-system-monitor|bugfix|P1|Host Storage Kuma|PASS|activity:471853`.

## 1.1.0 - 2026-07-13

- Corretti recovery Host, Network, Storage e Software senza modificare timeout,
  retry o heartbeat Kuma.
- Stabilizzata l’identità Wi-Fi e preservati i timestamp originali del replay.
- Corretti soglia assoluta filesystem, inode FUSE e recovery I/O su journal pulito.
- Corretta la race DNF `Started` con retry fino allo stato terminale.
- Aggiunte deduplicazione esatta e riconciliazione dello stato endpoint.
- Aggiunti dashboard, timeline, trend 24h/7d, storico servizi e Prometheus opzionale.
- Verificati 92 test, 17 self-check, tutti i collector reali, systemd, udev e SQLite.

Timeline: `2026-07-13|fedora-system-monitor|bugfix|P1|Kuma recovery|PENDING|activity:471852`.

## 1.0.1 - 2026-07-10

- Corretto escaping delle istanze udev e race della cache su remove immediato.
- Ridotte le capability: `CAP_SYS_ADMIN` solo sul daily; rimossa `CAP_SYS_RAWIO`.
- Rese atomiche e ordinate le notifiche alert concorrenti.
- Corretti bucket completi, merge, duplicati, null e contatori negli aggregati.
- Sostituito il full VACUUM automatico con checkpoint WAL e optimize.
- Aggiunti audit sintetico di crescita e test di concorrenza; 84 test PASS.

## 1.0.0 - 2026-07-10

- Attività 593184 completata con architettura Python, SQLite WAL e systemd.
- Aggiunti collector a 1, 5, 15, 60 minuti, giornalieri e settimanali.
- Aggiunti journal follower, udev, NetworkManager, lifecycle e sleep hooks.
- Aggiunti alert con durata, isteresi, deduplica, cooldown e recovery.
- Aggiunti inventari hardware e software, retention con aggregazione e backup.
- Aggiunta CLI amministrativa con output umano, JSON, CSV e testo.
- Creati e verificati cinque Push Monitor Uptime Kuma, ID 39-43.
- Corretto il replay journal mediante identità cursor persistente.
- Corretto il reporting SQLite non privilegiato in presenza di WAL.
- Registrato l’incidente host NTFS del 9 luglio 2026.
- Verificati 68 test automatici e tutti i collector reali con esito `ok`.

Timeline: `2026-07-10|fedora-system-monitor|infra|P1|Host monitor|PASS|activity:593184`.
