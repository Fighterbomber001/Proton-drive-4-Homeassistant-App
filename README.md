# Proton Drive Backup für Home Assistant OS

Diese App verbindet Home Assistant mit deinem Proton Drive. Sie meldet dich bei Proton an, überträgt fertige Backup-Archive und zeigt, **welche Sicherung zuletzt bestätigt wurde**. Den Zeitplan und die Backup-Inhalte verwaltest du weiterhin in Home Assistant.

[Zum Handbuch](HANDBUCH.md) · [Integration für das Backup-Menü](https://github.com/Fighterbomber001/Proton-drive-4-Homeassistant)

## Neu in Version 1.0.2

Im App-Store und auf der App-Seite siehst du wieder den pink-lila Ordner von [Proton Drive](https://proton.me/drive). Im Backup-Menü liefert die [Integration ab 1.0.2](https://github.com/Fighterbomber001/Proton-drive-4-Homeassistant) das gleiche Symbol. Deine bisherige Kopplung bleibt erhalten.

## Änderungen in Version 1.0.1

Fehlt ein Archiv in Proton Drive oder ist ein einzelner Eintrag ungültig, bleiben die übrigen Sicherungen sichtbar. Bei erneuten Abfragen lädt die App unveränderte Manifeste mit bekannter Revision nur einmal herunter.

[Änderungen](CHANGELOG.md) · [Antworten auf die Codeprüfung und Testergebnisse](docs/review-2026-12-30.md)

## Während des Uploads

![App-Dashboard: Konto verbunden, „Automatische Sicherung“ wird übertragen; Startzeit und Abbruchknopf sind sichtbar](docs/bilder/dashboard-upload.png)

*Beispielansicht mit erfundenen Daten.* Unter **Aktiver Upload** siehst du, welches Archiv gerade übertragen wird. **Ausstehende Uploads** zählt nur die wartenden Aufträge – eine Null bedeutet also nicht, dass der aktive Upload fertig ist.

## Nach der Bestätigung

![Beispiel einer Sicherungsliste in der App mit Namen, Datum und Größe der bestätigten Proton-Kopien](docs/bilder/dashboard-sicherungen.png)

Die Tabelle zeigt bis zu **14 bestätigte Sicherungen**, neueste zuerst. Das Sicherungsdatum des ersten Eintrags erscheint auch unter **Letzte bestätigte Sicherung**. Die 14 Zeilen begrenzen nur die Anzeige: Die native Anbindung löscht keine Proton-Kopien. Beim Öffnen lädt das Dashboard den Status sofort; solange es sichtbar bleibt, fragt es ihn alle 30 Sekunden für höchstens zehn Minuten erneut ab. Geplante Backups laufen auch bei geschlossenem Dashboard.

## Installation und Betrieb

Einzelne ungültige Inventareinträge oder fehlende Archive blenden die übrigen
Sicherungen nicht aus. Die App protokolliert die Anzahl ausgelassener Einträge.
Unveränderte Manifeste werden bei weiteren Abfragen aus einem begrenzten
Arbeitsspeicher-Cache gelesen; die Archive werden weiterhin erneut geprüft.
Der Download prüft die tatsächlichen Archivbytes mit SHA-256.

**Speicher aufräumen:** Home Assistant löscht über diese Anbindung keine
Proton-Kopien. Aufbewahrungsregeln in Home Assistant räumen Proton Drive
deshalb nicht auf. Die manuelle Reihenfolge erklärt das
[Handbuch](HANDBUCH.md#ablage-und-aufbewahrung-in-proton-drive).

- **Voraussetzungen:** Home Assistant OS auf amd64 (x86-64), Home Assistant Core ab 2026.11.2 und ein Proton-Konto mit genügend Speicher.
- **App installieren:** Füge dieses Repository im **App-Store** von Home Assistant hinzu. Die App-Konfiguration, die Proton-Anmeldung und den lokalen Kopplungsschlüssel erklärt das [Handbuch](HANDBUCH.md).
- **Sicherungsort aktivieren:** Installiere zusätzlich die [Integration](https://github.com/Fighterbomber001/Proton-drive-4-Homeassistant) über den **Marketplace** und wähle **Proton Drive** im normalen Backup-Menü.
- **Wiederherstellung erproben:** Lade ein Testarchiv von Proton Drive herunter. Dabei prüft die App Größe und SHA-256. Bewahre den Home-Assistant-Notfallschlüssel und eine weitere Sicherung unabhängig auf; ein erfolgreicher Download allein ist noch kein System-Restore.

[Handbuch](HANDBUCH.md) · [Sicherheit](SECURITY.md) · [Disclaimer](DISCLAIMER.md)

Dies ist ein unabhängiges Community-Projekt, kein offizielles Produkt von Proton oder Home Assistant. „Proton“ und „Proton Drive“ sind Marken der Proton AG; siehe [Protons Nutzungsbedingungen](https://proton.me/legal/terms), Abschnitt 8. Die App lädt die Proton-CLI von Proton beim Erstellen des App-Images herunter. Die CLI ist nicht Teil des Repository-Quellcodes.
