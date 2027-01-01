# Erklärung des Herstellers zur Barrierefreiheit

| | |
|---|---|
| **Produkt** | Weboberfläche von syslogGate, Version 0.2.1 |
| **Hersteller** | FROMIX, [www.fromix.de](https://www.fromix.de) |
| **Maßstab** | WCAG 2.1, Konformitätsstufen A und AA, im Hinblick auf die BITV 2.0 |
| **Stand** | Version 1.0.0 |
| **Art der Prüfung** | Selbstbewertung des Herstellers, keine Prüfung durch Dritte |

## Ergebnis

**Die Weboberfläche ist mit den geprüften Anforderungen vereinbar; für die PDF-Dateien gilt das
noch nicht.** Die automatisierte Prüfung aller 30 Ansichten ergab keine Verstöße gegen WCAG 2.1 A
und AA. Automatisierte Werkzeuge erfassen jedoch nur einen Teil der Kriterien. Eine vollständige
BITV-Prüfung mit Hilfsmitteln wie einem Screenreader hat bisher nicht stattgefunden.

## Bekannte Einschränkungen

| Bereich | Einschränkung | Alternative |
|---|---|---|
| PDF-Export von Audit-Log und Systemdokumentation | Die Dateien enthalten keine Strukturinformationen (Tags). Screenreader erkennen Überschriften und Tabellen nicht als solche. | Das Audit-Log ist in der Weboberfläche mit denselben Filtern zugänglich. Die Inhalte des Berichts stehen auf den Seiten *Gruppen*, *Hosts*, *Empfang*, *Ziele* und *Zertifikate*. |
| Zweiter Faktor | Der QR-Code ist nur sichtbar lesbar. | Der Schlüssel steht daneben als Text und lässt sich in die App eingeben. |
| Live-Log | Neue Zeilen erscheinen fortlaufend. | Die Aktualisierung lässt sich mit *Anhalten* stoppen. |

## Durchgeführte Prüfungen

| Prüfung | Umfang | Ergebnis |
|---|---|---|
| axe-core 4.14.1 (Prüfkern von axe DevTools), Regeln für WCAG 2.0 und 2.1 A/AA sowie Empfehlungen | 30 Ansichten, jeweils hell und dunkel, Breite 1280 und 320 Pixel (120 Durchläufe), Firefox 162 | 0 Verstöße |
| Umbruch bei 320 Pixel Breite (1.4.10) | 30 Ansichten | kein waagerechtes Scrollen der Seite; breite Tabellen scrollen in ihrem eigenen Bereich |
| Farbkontraste (1.4.3, 1.4.11) | Farben beider Farbschemata, bei jedem Build automatisiert berechnet | Mindestwerte eingehalten |
| Tastatur: sichtbarer Fokus (2.4.7) | 119 Fokuspositionen auf den Seiten Host, Einstellungen und Statistik, mit der Tabulatortaste durchlaufen | Fokus überall sichtbar |
| Tastatur: Sprunglink zum Inhalt (2.4.1) | Live-Log, mit Tastatur ausgelöst; als erstes Fokusziel in allen 30 Ansichten vorhanden | funktioniert |

axe-core konnte drei Regeln stellenweise nicht selbst entscheiden: Kontraste überlagerter oder
sehr kurzer Texte, den Namen der Schaltflächen „+“ und „−“ im Diagramm sowie eine leere
Tabellenzelle in der Anzeige der Systemwerte. Die Farben deckt die Kontrastberechnung ab, die
Schaltflächen haben eine ausgeschriebene Bezeichnung, die leere Zelle steht für einen nicht
gesetzten Wert.

In der ersten Prüfung gefundene Verstöße wurden vor dieser Version behoben: Links im Fließtext
waren nur an der Farbe erkennbar, scrollbare Bereiche nicht sicher mit der Tastatur erreichbar,
und drei Ansichten waren bei 320 Pixel zu breit. In Version 0.2.0 war
zusätzlich der Reiter *Weboberfläche* der Einstellungen bei 320 Pixel zu breit; das ist seit
Version 0.2.1 behoben.

**Nicht geprüft:** Bedienung mit Screenreader, vergrößerte Textabstände (1.4.12) und
Verständlichkeit der Texte durch Testpersonen.

## Eigenschaften der Oberfläche

- Sprunglink, Landmarken, Überschriftenstruktur und ausgezeichnete Sprache
- Statusmeldungen und Fehler als solche ausgezeichnet
- Ergebnisse stehen immer auch als Text, nicht nur als Farbe
- helles und dunkles Farbschema, reduzierte Bewegung nach Systemeinstellung
- keine Zeitbegrenzung bei der Eingabe

## Hinweis für öffentliche Stellen

Dieses Dokument unterstützt die Beschaffung und Ihre eigene Bewertung. Die Erklärung zur
Barrierefreiheit nach § 12b BGG und § 7 BITV 2.0 oder nach Landesrecht gibt die öffentliche
Stelle selbst ab; sie wird durch diese Herstellererklärung nicht ersetzt.

## Barrieren melden

Bitte melden Sie Barrieren als [Issue](https://github.com/fromix-de/sysloggate/issues) oder über
den Kontakt auf [www.fromix.de](https://www.fromix.de).
