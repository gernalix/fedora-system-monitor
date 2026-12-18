# Monitoraggio ventole — 2026-12-02

Obiettivo: registrare RPM e rilevare anomalie di raffreddamento su Fedora senza controllare le ventole, senza duplicare FSM.

Vincoli: MegaVault master a6149c6c0b3f2311af47d3894e8f2b38f1624bb0; solo Fedora, singolo writer in worktree isolato; niente Actions, nuovi timer, dipendenze o privilegi; nessun invio di test reale. Repository base 2ab026ff6eda2c474ebbd1ed24b862c6c35ddd9a; Actions permissions enabled=false verificato prima delle modifiche.

Fatti: ThinkPad hwmon fan1/fan2 ~5067 RPM; ACPI fan1 0 RPM (non prova di guasto); /proc/acpi/ibm/fan level auto. Canali hwmon non dimostrano motori fisici indipendenti. Soglie CPU configurate 90/95 °C, isteresi 5 °C. Retention minuto 14 giorni.

- [x] Collector RPM al minuto, contesto CPU/load, identità stabile e distinzione zero/lettura assente.
- [x] Allarmi sostenuti e recuperi nel motore FSM; niente allarme su zero non validato, reset dopo gap/reboot, nessun duplicato dell'allarme termico.
- [x] Dashboard e documentazione; nessuna modifica schema o controllo hardware.
- [x] PASS_LOCAL Fedora: `PYTHONPATH=src PYTHONWARNINGS=error python3 -m unittest discover -s tests -p test_fan_monitoring.py -v` (8 test OK, exit 0); suite `PYTHONPATH=src PYTHONWARNINGS=error python3 -m unittest discover -s tests -q` (492 test, 1 skipped, exit 0; ResourceWarning SQLite durante la finalizzazione di connessioni); `python3 -m compileall -q src`, `git diff --check` (exit 0).
- [x] Deploy runtime 37a8a7b047f0f118bcaf0a03f78fb9bb54c93a03 con `sudo -n bash scripts/deploy-runtime.sh`: exit 0, controllo integrità concluso, timer attivo, collector Result=success/ExecMainStatus=0, firmware level auto.

Evidenza runtime SQLite (UTC, 2026-12-02): 05:33:18, ThinkPad fan1/fan2 5086 RPM, CPU 92.875 °C, load_1m 8.71; 05:34:19, 5082 RPM, CPU 92 °C, load_1m 6.99. ACPI fan1 0 RPM, observed_rotating=false in entrambe le letture; nessun alert fan.rpm. Firmware auto. Nessun test con arresto fisico.

Il deploy ha segnalato drift preesistente delle unità Oracle credentials/probe e Telegram autodelete/notification-history/read-receipt-watch (service e timer). Non sincronizzate: fuori scope e non necessarie al collector ventole.

Residui: nessuna prova di un guasto fisico; retention minuto 14 giorni, nessun archivio pluriennale degli RPM. Next action: nessuna per il monitoraggio richiesto; eventuale aggregazione storica o verifica del drift systemd sono task separati.

## Verifica prestazioni del 18 dicembre 2026

Ambito del writer FSM sul ramo `task/fsm-daily-io-sensors-20261218`
(base `0b430932`, Fedora). La verifica non cambia il profilo energetico,
il controllo delle ventole, i provider o le destinazioni di backup.

- [x] Nei campioni caldi entrambi i canali ThinkPad riportano rotazione.
  Una lettura isolata a 65 535 RPM su entrambi a freddo ha alzato il
  riferimento persistente, falsando il contesto delle letture seguenti.
- [x] Quattro manutenzioni giornaliere hanno superato il limite di
  1 200 s. Le ricevute interrotte non indicano la fase precisa. Verificare
  il costo delle letture a cache fredda senza ridurre i controlli SQLite.

- [x] Per il solo chip `thinkpad`, 65 535 viene trattato come lettura
  non disponibile. Un canale già noto resta sorvegliato, anche se il
  primo valore successivo è zero. Si riapprende il picco dalle letture
  valide senza modificare lo storico. Il picco osservato non è il regime
  nominale dichiarato dal produttore.
- [x] Riproducendo 18 777 campioni su hwmon simulato, i campioni a
  temperatura almeno 95 °C con alta rotazione riconosciuta passano da
  316 a 613 su 718. La differenza riguarda la classificazione.
- [x] PASS_LOCAL Fedora, `PYTHONPATH=src:tests PYTHONWARNINGS=error python3 -B -m unittest -q test_unit_resources test_fan_monitoring`
  (33 test, exit 0). I due casi di regressione ThinkPad fallivano prima
  della correzione.

Next action — confrontare le finestre del journal con entrambi i filtri,
misurare il controllo del backup isolato e verificare separatamente il
runtime installato. Nessuna sostituzione del controllo di integrità.
