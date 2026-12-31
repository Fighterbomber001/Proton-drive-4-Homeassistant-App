# 1.0.1

- Defekte Inventareinträge und fehlende Archive blockieren intakte Sicherungen
  nicht mehr; mehrdeutige Kennungen werden ausgelassen.
- Revisionsgebundener Manifest-Cache spart wiederholte CLI-Downloads.
  Archivprüfung und SHA-256-Prüfung beim Restore bleiben erhalten.
- Gemischte Listen und Cacheänderungen getestet; Linux-Testpipeline ergänzt.
- Manuelle Bereinigung dokumentiert. Automatisches Löschen bleibt gesperrt,
  da Proton-CLI 0.7.0 im Papierkorb nach Namen auswählt.

# 1.0.0

Die App ist der lokale Übertragungsdienst für den Proton-Drive-Sicherungsort
in Home Assistant. Das Dashboard zeigt bis zu 14 bestätigte Sicherungen mit
Datum und Größe. Es aktualisiert sich nur bei sichtbarer Seite für höchstens
zehn Minuten, ohne Archive für die Anzeige herunterzuladen.
