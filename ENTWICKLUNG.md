# Wie eine Sicherung bestätigt wird

Home Assistant entscheidet, **was** gesichert wird. Das Integrations-Repository verbindet das Backup-Menü mit dieser App. Hier liegen die interne HTTP-Schnittstelle, die Proton-Anmeldung, die Übertragung und das Dashboard.

| Frage | Einstieg im App-Code | Wichtige Grenze |
| --- | --- | --- |
| Wer darf eine Übertragung anfordern? | `proton_drive_backup/rootfs/app/proton_backup/native_api.py` | Interne Kopplung mit eigenem Schlüssel; nicht die Browser-Anmeldung. |
| Wann ist eine Proton-Kopie im Inventar sichtbar? | `native_storage.py` im selben Ordner | Archiv zuerst speichern, Identität und Größe prüfen, dann Manifest veröffentlichen und zurücklesen. Ein abgebrochener Transfer ist kein bestätigter Inventareintrag. |
| Was wird beim Download geprüft? | `NativeStorage.download_backup` und die Download-Route in `native_api.py` | Größe und SHA-256 gegen das Manifest prüfen; nur die zu genau dieser Prüfung gehörende temporäre Datei streamen und anschließend entfernen. |
| Was zeigt „Letzte bestätigte Sicherung“? | `native_history.py` und `static/app.js` | Dasselbe Sicherungsdatum wie in der ersten bestätigten Tabellenzeile. „Keine“, „veraltet“ und „nicht verfügbar“ sind verschiedene Zustände. |
| Was halten Fehlerprotokolle fest? | `events.py` und `redaction.py` | Bekannte Fehlerkategorien sind für Diagnosezwecke geeignet; keine Zugangsdaten oder vollständigen Dienstantworten veröffentlichen. |

## Inventarprüfung und Zwischenspeicher

`NativeStorage.list_backups` schließt inhaltlich ungültige Manifestdatensätze, fehlende Archivdateien oder Ablageordner und abweichende Archiv-UIDs oder Größen einzeln aus. Bei doppelten Backup-IDs entfernt es alle mehrdeutigen Kandidaten aus dem Ergebnis. Andere gültige Sicherungen bleiben sichtbar. Die Warnung protokolliert ausschließlich eine Anzahl. Fehler bei Anmeldung, Netzwerk, Abbruch, Manifestdownload oder lokalem Dateizugriff bleiben Fehler der gesamten Abfrage. Die Grenzen von 128 Installationsordnern und 1.024 passenden Manifesten bleiben bestehen.

Der nur im Arbeitsspeicher gehaltene Manifestcache übernimmt ausschließlich erfolgreich validierte Datensätze. Ein Treffer verlangt denselben Manifestpfad und dieselbe UID, Größe, Änderungszeit und Revisionskennung. Ohne Revisionskennung wird nicht zwischengespeichert. Jede Liste prüft das zugehörige Archiv erneut auf Existenz, UID und Größe. Entfernte Manifeste werden aus dem Cache entfernt; Rückgaben sind vom Cache getrennte Kopien.

Eine kalte Inventarabfrage bleibt linear zur Anzahl der erfassten Datensätze. Wiederholte Abfragen vermeiden den erneuten Download unveränderter Manifeste; sie laden keine vollständigen Archive herunter. Gezielte Upload-Prüfungen, Metadatenabfragen und Archivdownloads umgehen diesen Cache. Die Archivprüfung mit Größe und SHA-256 beim Download bleibt unverändert. Die Liste erkennt keine beliebige Beschädigung der Archivbytes und weist keine funktionierende Systemwiederherstellung nach.

## Löschen bleibt ausdrücklich nicht unterstützt

Das Dockerfile legt Proton-CLI 0.7.0 mit SHA-512-Prüfung fest. In diesem offiziellen Quellstand akzeptiert die [Papierkorb-Auflösung nur ein Pfadsegment](https://github.com/ProtonDriveApps/sdk/blob/cli/v0.7.0/cli/src/cli/paths.ts#L218-L223) und wählt den ersten Eintrag mit [passendem entschlüsseltem Namen](https://github.com/ProtonDriveApps/sdk/blob/cli/v0.7.0/cli/src/cli/paths.ts#L267-L274). Der [Löschbefehl](https://github.com/ProtonDriveApps/sdk/blob/cli/v0.7.0/cli/src/commands/fileSystem/commandFileSystemDelete.ts#L12-L20) verwendet diese Auflösung vor dem SDK-Aufruf. Ein UID-Vergleich nach dem Aufruf käme für eine sichere Auswahl zu spät; `/trash/<UID>/<Name>` wird abgewiesen, `/trash/<UID>` sucht einen Namen.

`NativeStorage.delete_backup` und die HTTP-Route verweigern deshalb das Löschen mit `delete_not_supported`; `/v1/status` meldet `delete_supported: false`. Die Integration kündigt DELETE nicht als unterstützte Operation an. Aufbewahrungsregeln in Home Assistant entfernen hier keine Proton-Kopien. Eine spätere Löschfunktion benötigt eine geprüfte UID-gebundene Schnittstelle und eigene Behandlung von Teilfehlern. Die manuelle Bereinigung genau eines Manifest-/Archivpaars steht im [Handbuch](HANDBUCH.md#eine-bestimmte-proton-kopie-manuell-entfernen).

## Lokal testen

Im Stamm dieses Repositorys Python 3.12+, `aiohttp` und Node.js bereitstellen. Dann `python -B -m unittest discover -s tests -t .` ausführen. Die Tests arbeiten mit synthetischen Daten, temporären Dateien und lokalen Gegenstellen, nicht mit einem Proton-Konto. Die neue Linux-Testpipeline führt die gesamte Suite mit Python 3.12 und 3.14 sowie Node.js 22 aus. Sie prüft dabei auch den Shell-Einstiegspunkt. Ein Docker-Imagebau ist ein zusätzlicher Prüfschritt; dafür muss die im Dockerfile festgelegte Proton-CLI von Proton bezogen werden können.

Der Testbetrieb bestätigt keine Wiederherstellung einer konkreten Home-Assistant-Installation.

Die ergänzten Inventar- und Cachefälle, Quellenprüfung, Testzahlen und Plattformgrenzen stehen in [Prüfung vom 30.12.2026](docs/review-2026-12-30.md).
