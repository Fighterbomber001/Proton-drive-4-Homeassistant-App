# 1.0.2

- Der pink-lila Ordner von [Proton Drive](https://proton.me/drive) ist wieder im App-Store, in der App-Liste und auf der App-Seite zu sehen.
- Das Symbol im Backup-Menü wird mit der Integration 1.0.2 aktualisiert.
- Ein zusätzlicher Test prüft die Sicherungsliste nach einer Änderung an einem bereits eingelesenen Manifest. Eine beschädigte Fassung darf andere Sicherungen nicht verdecken. Nach der Reparatur muss der Eintrag wieder erscheinen.

# 1.0.1

- Einzeln beschädigte Inventareinträge und fehlende oder ausgetauschte Archive
  lassen die übrigen Sicherungen sichtbar. Mehrdeutige Kennungen werden
  ausgelassen. Die Anzahl erscheint als Warnung ohne Namen oder Pfade.
- Wiederholte Inventarabfragen laden Manifeste mit unveränderter Remote-Revision
  aus einem begrenzten Arbeitsspeicher-Cache. Die Archive werden erneut geprüft;
  Upload-Wiederholungen, gezielter Abruf und Restore umgehen den Cache.
- Neue Tests decken gemischte Listen, Cacheänderungen und Fehlergrenzen ab.
  Eine Linux-Testpipeline ergänzt die lokalen Prüfungen.
- Handbuch: manuelle Bereinigung erklärt. Automatisches Löschen bleibt mit
  Proton-CLI 0.7.0 gesperrt; Home-Assistant-Aufbewahrung räumt Proton nicht auf.

# 1.0.0

Die App ist der lokale Übertragungsdienst für den Proton-Drive-Sicherungsort
in Home Assistant. Das Dashboard zeigt bis zu 14 bestätigte Sicherungen mit
Datum und Größe. Es aktualisiert sich nur bei sichtbarer Seite für höchstens
zehn Minuten, ohne Archive für die Anzeige herunterzuladen.
