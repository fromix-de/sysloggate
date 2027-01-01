<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="syslogGate" width="420">
  </picture>
</h1>

<p align="center"><strong>Deutsch</strong> | <a href="README.en.md">English</a></p>

**syslogGate nimmt Protokolldaten nur von freigegebenen Systemen an, prüft sie und leitet sie weiter.** Server, Firewalls
und Netzwerkgeräte senden an syslogGate statt unmittelbar an SIEM oder Protokollarchiv. Was unbekannt oder fehlerhaft ist,
wird abgewiesen, angezeigt und lässt sich mit wenigen Klicks entscheiden.

syslogGate wurde bei [FROMIX](https://www.fromix.de) für Behörden, kritische Infrastrukturen und andere Betreiber
getrennter Netze entwickelt. Es läuft als fertige Appliance auf [gateOS](https://github.com/fromix-de/gateos), das auf
OpenBSD basiert, vollständig im eigenen Netz und unter der MIT-Lizenz.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/de/overview-dark.webp">
  <img src="docs/images/de/overview.webp" alt="Übersicht von syslogGate: Nachrichten des Tages, offene Entscheidungen und Auffälligkeiten">
</picture>

**[Schnelleinstieg](docs/HANDBUCH.md#schnelleinstieg)** · **[Handbuch](docs/HANDBUCH.md)** ·
**[Unterlagen für Beschaffung und Prüfung](#unterlagen-für-beschaffung-und-prüfung)**

## Das Problem

Ein zentrales Protokollsystem muss Daten aus vielen Netzen annehmen, auch aus solchen mit geringerem Schutzbedarf. Oft
steht es dafür jedem Absender offen: Jedes System kann beliebige Nachrichten einspeisen, eine fehlerhafte Anwendung kann
es überfluten, und niemand bemerkt, wenn ein Server verstummt. syslogGate setzt dazwischen eine Stelle, an der jeder
Absender freigegeben sein muss, jede Nachricht geprüft wird und nachvollziehbar ist, wer was wann freigegeben hat.

```mermaid
flowchart LR
    S["Server, Firewalls,<br>Netzwerkgeräte"] --> G["syslogGate<br>nur freigegebene Absender<br>und gültige Nachrichten"]
    G --> Z["SIEM"]
    G --> A["Protokollarchiv"]
    S --> F["Firewall sperrt<br>den direkten Weg"]
```

## Auf einen Blick

### Annahme steuern

| | |
|---|---|
| **Alles zu, bis es freigegeben ist** | Nachrichten unbekannter Absender werden verworfen und zur Entscheidung angezeigt. Die letzte gültige Konfiguration gilt auch dann, wenn syslogGate selbst gestoppt ist. |
| **Strenge Formatprüfung** | RFC 5424, RFC 3164 oder Toleranz je Gruppe, mit Maximalgröße und Ratenlimit. Steuerzeichen werden bereinigt. |
| **10 fertige Profile** | Filterwerte und Hinweise zur Einrichtung für OpenBSD, Linux, Windows, Fortinet, Palo Alto Networks, Sophos, Cisco, HPE Aruba und LANCOM, dazu eigene Profile. |
| **Freigeben aus dem Live-Log** | Eine unbekannte Quelle öffnen, Gruppe und Gültigkeit wählen, freigeben oder dauerhaft ignorieren. |
| **Ganze Netze und befristete Freigaben** | Ein Netz in einem Schritt freigeben, mit Ausnahmen. Eine Freigabe endet auf Wunsch von selbst. |
| **UDP, TCP und TLS** | TLS ab 1.2, auf Wunsch nur mit Clientzertifikat Ihrer PKI. Eine Gruppe lässt sich an bestimmte Empfänger binden. |

### Weiterleiten

| | |
|---|---|
| **Mehrere Ziele** | Jedes Ziel erhält alle Nachrichten oder nur die ausgewählter Gruppen und ab einem Schweregrad, zum Beispiel das SIEM nur Warnungen und das Archiv alles. |
| **Puffer auf der Festplatte** | Ist ein Ziel nicht erreichbar, warten die Nachrichten bis zur eingestellten Größe und werden nachgeliefert. |
| **Gestörte Ziele fallen auf** | Übersicht und E-Mail nennen Ziele, die keine Nachrichten erhalten. |
| **Einheitliches Format** | Weitergeleitet wird nach RFC 5424, mit der geprüften Absenderadresse in jeder Nachricht. |

### Erkennen und nachweisen

| | |
|---|---|
| **Anomalieerkennung** | Sechs Indikatoren vergleichen jeden Host mit seinem eigenen Verhalten: sprunghafter Anstieg, mehr Protokollfehler, neue Nachrichtenklasse, ungewöhnliche Uhrzeit, nicht zugelassene Empfänger, verstummte Hosts. |
| **Sensible Daten geschwärzt** | Erkannte Benutzernamen, Passwörter, Token und Kontonummern sind in der Oberfläche unkenntlich. Jede Aufdeckung steht im Audit-Log. |
| **System, das sich selbst dokumentiert** | Auf Knopfdruck entsteht ein PDF mit Netz, Regelwerk, Filtern, Zielen, Benutzern und Konfigurationsdateien, zugeordnet zum IT-Grundschutz-Kompendium (Edition 2023). |
| **Audit-Log** | Jede Änderung über die Oberfläche mit Person, Zeitpunkt und Adresse, 730 Tage aufbewahrt, filterbar und als PDF exportierbar. |
| **Statistik** | Verlauf, Absender, Empfänger und Gründe der Abweisungen, stufenlos vergrößerbar. |
| **Tägliche E-Mail** | Unbekannte Quellen, Auffälligkeiten und Störungen in einer Nachricht, Störungen auf Wunsch sofort. |

### Zuverlässig betreiben

Mit gateOS als Unterbau kommt dazu:

| | |
|---|---|
| **Hochverfügbarkeit** | Zwei Knoten mit gemeinsamen Adressen und abgeglichener Konfiguration. Fällt einer aus, übernimmt der andere. |
| **Ändern mit Rückweg** | Einstellungen sammeln sich in einem Entwurf und werden geprüft, bevor sie gelten. Riskante Änderungen an Netz und Zugang nimmt das System nach 120 Sekunden zurück, wenn niemand sie bestätigt. |
| **Paketfilter folgt von selbst** | Offen sind nur die Ports der aktiven Empfänger für die zugelassenen Netze und der Weg zu den eingetragenen Zielen. |
| **Signierte Aktualisierungen** | syslogGate, gateOS, OpenBSD-Korrekturen und Pakete auf einer Seite, nur mit gültiger Signatur, auch ohne Internetzugang. |
| **Sicherung** | Jede Nacht automatisch, auf Wunsch verschlüsselt auf ein anderes System, dazu eine Gesamtsicherung für Ersatzhardware. |
| **Anbindung ans Netz** | IPv6 zusätzlich zu IPv4 auf jeder Schnittstelle, Bündel mit LACP und VLANs. |
| **Getrennte Netze** | Verwaltung, Absender und Ziele liegen auf eigenen Schnittstellen und in getrennten Routing-Domains. |

### Für Ihre Umgebung gemacht

| | |
|---|---|
| **Kein Cloud-Zwang, keine Telemetrie** | Kein Konto beim Hersteller, keine nachgeladenen Inhalte, keine Nutzungsdaten an FROMIX oder Dritte. |
| **Kein Anbieterzwang** | Die Weiterleitung nutzt den offenen Standard RFC 5424. Das auswertende System wählen und wechseln Sie frei. |
| **Offener Quellcode** | MIT-Lizenz, mit Software-Stückliste (SBOM) je Version. Auch OpenBSD und der Protokolldienst syslog-ng darunter sind quelloffen. |
| **Getrennte Aufgaben** | Sechs Rollen von der Freigabe bis zur Revision, auf Wunsch zweiter Faktor je Konto und Anmeldung über Active Directory oder LDAP. |
| **Minimale Rechte** | Weder der Dienst noch syslog-ng läuft als root. Der Dienst sieht nur die Dateien, die er braucht (`pledge`, `unveil`). |
| **Barrierearm und zweisprachig** | Ausgerichtet auf WCAG 2.1 AA und BITV 2.0, mit der Tastatur bedienbar, hell und dunkel, Deutsch und Englisch. |

## Einblicke

| Unbekannte Quelle entscheiden | Auffälligkeiten untersuchen |
|---|---|
| [![Freigabeseite mit Nachricht, Gruppe und Gültigkeit](docs/images/de/approve.webp)](docs/images/de/approve.webp) | [![Übersicht mit aufgeklappten Auffälligkeiten](docs/images/de/anomalies.webp)](docs/images/de/anomalies.webp) |
| **Nachrichten verfolgen** | **Statistik auswerten** |
| [![Live-Log mit Ergebnis der Prüfung und Stand der Übertragung](docs/images/de/log.webp)](docs/images/de/log.webp) | [![Statistik mit Verlauf und Zusammensetzung der Nachrichten](docs/images/de/stats.webp)](docs/images/de/stats.webp) |

<details>
<summary>Eine Seite aus der Systemdokumentation: Zuordnung zum IT-Grundschutz</summary>

<img src="docs/images/de/pdf-grundschutz.webp" alt="Seite des PDF mit Anforderung, Beitrag des Systems und Aufgaben des Betreibers" width="640">

</details>

Alle Bilder zeigen erfundene Beispieldaten. Mehr davon im [Handbuch](docs/HANDBUCH.md#bedienung).

## Erste Schritte

1. Rechner oder virtuelle Maschine mit amd64-Prozessor, 2 GB Arbeitsspeicher und mindestens 11 GB Datenträger
   bereitstellen, empfohlen mit drei Netzwerkkarten.
2. Vom Installationsmedium starten. Es richtet gateOS und syslogGate gemeinsam ein, ohne Internetzugang.
3. In der Weboberfläche anmelden. Eine Checkliste führt durch die Inbetriebnahme.

Schritt für Schritt mit Bildern: **[Schnelleinstieg](docs/HANDBUCH.md#schnelleinstieg)**. syslogGate lässt sich auch auf
einem vorhandenen OpenBSD-System [installieren](docs/HANDBUCH.md#installation-auf-openbsd); die Funktionen von gateOS
entfallen dann.

## Einordnung und Grenzen

- **syslogGate ist kein Archiv und kein SIEM.** Es hält angenommene Nachrichten standardmäßig nur 24 Stunden vor.
  Aufbewahrung und Auswertung übernehmen Ihre Ziele.
- **Es ersetzt keine Firewall.** Sie muss den direkten Weg der Absender zum auswertenden System sperren.
- **Über UDP ist die Absenderadresse fälschbar.** Ein sicherer Nachweis der Herkunft braucht TLS mit Clientzertifikat.
- **Syslog kennt keine Empfangsbestätigung.** Bei einem Verbindungsabbruch oder Ausfall können einzelne Nachrichten
  fehlen; das Handbuch nennt die Fälle.
- **Der Cluster ist mit virtuellen Maschinen erprobt**, noch nicht auf eigener Hardware.

Den kontrollierten Zugang zu Updates aus abgeschotteten Netzen übernimmt der Baustein
[patchGate](https://github.com/fromix-de/patchgate).

## Unterlagen für Beschaffung und Prüfung

| Dokument | Für wen | Inhalt |
|---|---|---|
| [Handbuch](docs/HANDBUCH.md) | Administration | Schnelleinstieg, Bedienung, Installation, Technik und Sicherheit |
| [COMPLIANCE.md](COMPLIANCE.md) | Informationssicherheitsbeauftragte | Anforderungen aus OPS.1.1.5, DER.1 und CON.3 einzeln zugeordnet, mit Textbausteinen für das Sicherheitskonzept |
| [DATENSCHUTZ.md](DATENSCHUTZ.md) | Datenschutzbeauftragte | Vorlagen für das Verzeichnis von Verarbeitungstätigkeiten und die Datenschutz-Folgenabschätzung |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) | Beschaffung, Beauftragte für Barrierefreiheit | Herstellererklärung nach WCAG 2.1 AA und BITV 2.0 mit Testergebnissen und bekannten Einschränkungen |
| [Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md) | Administration | Betriebssystem, Netz, Cluster, Sicherung und Aktualisierung |

> [!NOTE]
> Die Unterlagen sind Selbstauskünfte des Herstellers, keine Zertifikate. syslogGate ist weder
> vom BSI zertifiziert noch von einer externen Stelle auf Barrierefreiheit geprüft. Ein Produkt
> allein erfüllt keinen Grundschutz-Baustein; welche Aufgaben bei Ihnen bleiben, steht in der
> Zuordnung bei jeder Anforderung.

## Unterstützung und Kontakt

Einführung, Betrieb und Fragen zum Sicherheitskonzept: [www.fromix.de](https://www.fromix.de).
Fehler und Wünsche nehmen wir als
[Issue](https://github.com/fromix-de/sysloggate/issues) entgegen. Sicherheitslücken melden Sie
bitte nicht öffentlich, sondern über den Kontakt auf [www.fromix.de](https://www.fromix.de).

## Lizenz

[MIT](LICENSE). syslogGate basiert auf OpenBSD und ist nicht mit dem OpenBSD-Projekt verbunden.
