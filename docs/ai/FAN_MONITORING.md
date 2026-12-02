# Monitoraggio ventole — 2026-12-02

Obiettivo: registrare RPM e rilevare anomalie di raffreddamento su Fedora senza controllare le ventole, senza duplicare FSM.

Vincoli: MegaVault master a6149c6c0b3f2311af47d3894e8f2b38f1624bb0; solo Fedora, singolo writer in worktree isolato; niente Actions, nuovi timer, dipendenze o privilegi; nessun invio di test reale. Repository base 2ab026ff6eda2c474ebbd1ed24b862c6c35ddd9a; Actions permissions enabled=false verificato prima delle modifiche.

Fatti: ThinkPad hwmon fan1/fan2 ~5067 RPM; ACPI fan1 0 RPM (non prova di guasto); /proc/acpi/ibm/fan level auto. Canali hwmon non dimostrano motori fisici indipendenti. Soglie CPU configurate 90/95 °C, isteresi 5 °C. Retention minuto 14 giorni.

- [x] Collector RPM al minuto, contesto CPU/load, identità stabile e distinzione zero/lettura assente.
- [x] Allarmi sostenuti e recuperi nel motore FSM; niente allarme su zero non validato, reset dopo gap/reboot, nessun duplicato dell'allarme termico.
- [x] Dashboard e documentazione; nessuna modifica schema o controllo hardware.
- [x] PASS_LOCAL Fedora: `PYTHONPATH=src PYTHONWARNINGS=error python3 -m unittest discover -s tests -p test_fan_monitoring.py -v` (8 test OK, exit 0); suite `PYTHONPATH=src PYTHONWARNINGS=error python3 -m unittest discover -s tests -q` (492 test, 1 skipped, exit 0; ResourceWarning SQLite durante la finalizzazione di connessioni); `python3 -m compileall -q src`, `git diff --check` (exit 0).
- [ ] Deploy del commit pubblicato tramite procedura runtime esistente, verifica campioni reali nella normale esecuzione FSM e fan control auto.

Residui: nessuna prova di un guasto fisico; nessun archivio pluriennale degli RPM. Next action: deploy e verifica runtime; non provocare arresti delle ventole o allarmi reali per test.
