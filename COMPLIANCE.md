# Zuordnung zum BSI IT-Grundschutz

| | |
|---|---|
| **Produkt** | syslogGate, Version 1.0.0: Konfigurationsoberfläche für den Protokolldienst syslog-ng auf OpenBSD |
| **Hersteller** | FROMIX, [www.fromix.de](https://www.fromix.de) |
| **Grundlage** | IT-Grundschutz-Kompendium, Edition 2023 |
| **Stand** | Version 1.0.0 |
| **Art des Dokuments** | Selbstauskunft des Herstellers, kein Zertifikat und kein Testat |

Dieses Dokument zeigt je Anforderung, was syslogGate zusammen mit syslog-ng technisch beiträgt und was bei Ihnen
bleibt. Es soll den Grundschutz-Check verkürzen, ersetzt ihn aber nicht: Anforderungen
erfüllt immer die Institution, nie ein Produkt allein. Das BSI hat diese Zuordnung nicht
geprüft. Es entwickelt den IT-Grundschutz derzeit zu „Grundschutz++“ weiter; bis zur Ablösung
bleibt der bisherige IT-Grundschutz in einer Übergangszeit anwendbar.

**Bewertung**

| Zeichen | Bedeutung |
|---|---|
| ● | Der technische Teil ist abgedeckt. |
| ◐ | syslogGate unterstützt die Anforderung teilweise; der Rest steht daneben. |
| ○ | Kein Beitrag: organisatorische Aufgabe oder Sache anderer Systeme. |

Die Stufen lauten B (Basis), S (Standard) und H (erhöhter Schutzbedarf).

## OPS.1.1.5 Protokollierung

| Anforderung | Stufe | | Beitrag von syslogGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A1 Erstellung einer Sicherheitsrichtlinie für die Protokollierung | B | ○ | [Textbaustein](#textbausteine-für-das-sicherheitskonzept) als Ausgangspunkt; die Systemdokumentation (PDF) enthält die umgesetzten Regeln. | Richtlinie erstellen, abstimmen und regelmäßig prüfen |
| A3 Konfiguration der Protokollierung auf System- und Netzebene | B | ◐ | Nimmt Protokolldaten über Syslog an. Die Anzeige verstummter Systeme unterstützt die geforderte Funktionsprüfung, unbekannte Absender werden sichtbar. | Protokollierung auf den Systemen einschalten, Prüfintervalle festlegen |
| A4 Zeitsynchronisation der IT-Systeme | B | ◐ | Leitet alle Nachrichten im einheitlichen Format RFC 5424 weiter und zeichnet die eigene Empfangszeit auf. | Uhren aller Systeme synchronisieren. Absender im älteren Format RFC 3164 übermitteln weder Jahr noch Zeitzone. |
| A5 Einhaltung rechtlicher Rahmenbedingungen | B | ◐ | Einstellbare Fristen mit automatischer Löschung, Schwärzung erkannter sensibler Daten, protokollierte Aufdeckung. Die Oberfläche bietet keine Funktion, um einzelne Nachrichten oder Audit-Einträge zu ändern oder zu löschen. | Rechtsgrundlage, Fristen, Beteiligung der Personalvertretung; Regelung für Administratoren mit root-Rechten. Vorlage: [DATENSCHUTZ.md](DATENSCHUTZ.md) |
| A6 Aufbau einer zentralen Protokollierungsinfrastruktur | S | ◐ | Kontrollierter Übergang vor dem zentralen Speicher, Weiterleitung an mehrere Ziele, Puffer bei Ausfall. | Zentraler Speicher, Netzsegment, Dimensionierung |
| A8 Archivierung von Protokollierungsdaten | S | ○ | syslogGate ist kein Archiv. | Archiv im auswertenden System |
| A9 Bereitstellung von Protokollierungsdaten für die Auswertung | S | ◐ | Filtert, vereinheitlicht und übergibt über eine Standardschnittstelle; Statistik je System. | Korrelation im SIEM. Die geforderte Aufbewahrung der unveränderten Originalform leistet syslogGate nicht: Nachrichten werden neu aufgebaut und Steuerzeichen ersetzt. |
| A10 Zugriffsschutz für Protokollierungsdaten | S | ◐ | Getrennte Rollen, darunter eine nur lesende für die Revision, keine Änderungsfunktion in der Oberfläche. Weboberfläche und syslog-ng laufen mit getrennten Konten ohne root-Rechte. Durch die Weiterleitung liegen die Daten außerhalb des Zugriffs der Absender. | Trennung der Zuständigkeiten; Personen mit root-Rechten auf dem System können Daten verändern. |
| A11 Steigerung des Protokollierungsumfangs | H | ◐ | Leitet Nachrichten fortlaufend statt in Intervallen weiter. | Umfang auf den Systemen erhöhen, Auswertung über den Informationsverbund |
| A12 Verschlüsselung der Protokollierungsdaten | H | ◐ | Transport über TLS ab Version 1.2, auf Wunsch mit gegenseitiger Anmeldung durch Zertifikate. | Digitale Signatur und verschlüsselte Speicherung sind nicht enthalten. |
| A13 Hochverfügbare Protokollierungsinfrastruktur | H | ◐ | Auf gateOS übernimmt in einem Paar der zweite Knoten Adresse und Konfiguration. Der Puffer überbrückt den Ausfall eines Ziels. | Hochverfügbarkeit der Ziele. Nachrichten im Puffer eines ausgefallenen Knotens bleiben bis zu dessen Rückkehr dort; während der Übernahme können Nachrichten fehlen. |

Die Anforderungen A2 und A7 sind entfallen.

## DER.1 Detektion von sicherheitsrelevanten Ereignissen

| Anforderung | Stufe | | Beitrag von syslogGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A1 Erstellung einer Sicherheitsrichtlinie für die Detektion | B | ○ | – | Richtlinie |
| A2 Einhaltung rechtlicher Bedingungen bei der Auswertung | B | ◐ | Schwärzung in der Voreinstellung; jede Aufdeckung ist auf 15 Minuten begrenzt und steht im Audit-Log. | Datenschutz- und Mitbestimmungsregelungen |
| A3 Festlegung von Meldewegen | B | ○ | Tägliche E-Mail und sofortige Meldung von Störungen an festgelegte Empfänger als ein möglicher Weg. | Meldewege festlegen und erproben |
| A4 Sensibilisierung der Mitarbeitenden | B | ○ | – | Schulung |
| A5 Einsatz von mitgelieferten Systemfunktionen zur Detektion | B | ◐ | Sechs Indikatoren sind ab Werk vorhanden. | Meldungen auswerten; Funktionen der übrigen Systeme aktivieren |
| A6 Kontinuierliche Überwachung und Auswertung | S | ◐ | Live-Log, Lagebild der letzten 24 Stunden und Aufgabenliste. | Zuständige benennen, Auswertung durchführen |
| A11 Nutzung einer zentralen Protokollierungsinfrastruktur | S | ◐ | Liefert geprüfte Daten an das zentrale System und weist auf Auffälligkeiten hin. | Werkzeug zur Auswertung, Signaturen |
| A13 Regelmäßige Audits der Detektionssysteme | S | ◐ | Systemdokumentation (PDF) und Audit-Log als Prüfunterlage. | Audit durchführen |
| A15 Zentrale Detektion und Echtzeitüberprüfung | H | ○ | Sofort gemeldet werden Störungen des Systems, keine Inhalte der Protokolle; diese nur als Anzeige und tägliche Zusammenfassung. | SIEM |
| A17 Automatische Reaktion | H | ○ | – | andere Systeme |

Zu A7, A9, A10, A12, A14, A16 und A18 leistet syslogGate keinen Beitrag. A8 ist entfallen.

## CON.3 Datensicherungskonzept

Die Zuordnung betrifft die Sicherung von syslogGate selbst, nicht die Ihrer übrigen Systeme.

| Anforderung | Stufe | | Beitrag von syslogGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A1 Erhebung der Einflussfaktoren | B | ○ | [Textbaustein](#textbausteine-für-das-sicherheitskonzept) mit Umfang und Inhalt | Anforderungen festlegen |
| A2 Festlegung der Verfahrensweisen | B | ◐ | Nächtliche Sicherung, Uhrzeit und Anzahl einstellbar (Standard: 02:00 Uhr, sieben Stände). | **Kopie auf ein separates Medium.** Die Sicherung liegt zunächst auf demselben System und genügt allein nicht. |
| A4 Erstellung von Datensicherungsplänen | B | ○ | Textbaustein; Wiederherstellung im [Handbuch](docs/HANDBUCH.md#sicherung-und-wiederherstellung) beschrieben | Plan übernehmen und ergänzen |
| A5 Regelmäßige Datensicherung | B | ◐ | Automatisch; eine versäumte Nacht wird nachgeholt, ein Fehler gemeldet. | Private TLS-Schlüssel gesondert sichern, sie sind nicht enthalten |
| A12 Sichere Aufbewahrung der Speichermedien | B | ○ | – | räumlich getrennte Aufbewahrung |
| A14 Schutz von Datensicherungen | B | ◐ | Ablage nur für den Dienst und root zugänglich. | Schutz der Kopien vor Zugriff und Überschreiben |
| A15 Regelmäßiges Testen | B | ○ | Anleitung zur Wiederherstellung | Test durchführen |
| A6 Entwicklung eines Datensicherungskonzepts | S | ○ | Textbaustein | Konzept |
| A13 Einsatz kryptografischer Verfahren | H | ○ | Sicherungen sind nicht verschlüsselt. | Verschlüsselung bei der Auslagerung |

A7 und A9 betreffen die Beschaffung eines Sicherungssystems und Online-Speicher. A3, A8, A10
und A11 sind entfallen.

## NET.3.2 Firewall

syslogGate ist keine Firewall und deckt den Baustein nicht ab. Es kann die Protokolle Ihrer
Firewall entgegennehmen und so den Weg der nach NET.3.2.A9 Protokollierung erzeugten Daten zum
zentralen Speicher absichern. Die Filterregeln zwischen Absendern, syslogGate und Zielen
müssen sicherstellen, dass kein Weg an syslogGate vorbeiführt.

## Mindeststandard des BSI

Der Mindeststandard zur Protokollierung und Detektion von Cyberangriffen, Version 2.1, richtet
sich an die Bundesverwaltung. Er verlangt unter PD.2.1.04, eine konforme Speicherfrist zu
bestimmen und die Daten nach Ablauf zu löschen; als Beispiel nennt er 90 Tage. Maßgeblich ist
die Frist des zentralen Speichers. In syslogGate sind die eigenen Fristen einstellbar; das
Journal wird dagegen nach Größe gelöscht, siehe
[DATENSCHUTZ.md](DATENSCHUTZ.md#speicherorte-und-fristen).

## Textbausteine für das Sicherheitskonzept

Angaben in eckigen Klammern sind zu ersetzen. Streichen Sie, was bei Ihnen nicht zutrifft.

### Protokollierung (zu OPS.1.1.5)

> Protokolldaten der IT-Systeme von [Institution] werden über syslogGate an [zentrales System]
> übermittelt. syslogGate nimmt Nachrichten ausschließlich von freigegebenen Systemen an und
> prüft sie auf Format, Größe und Menge. Nachrichten unbekannter Absender werden nicht
> weitergeleitet. Freigaben erteilt [Rolle]; jede Freigabe und jede Änderung wird mit Person
> und Zeitpunkt im Audit-Log erfasst. Die Übertragung erfolgt [durchgehend verschlüsselt über
> TLS / in den Netzen … unverschlüsselt, weil …]. Direkte Verbindungen der Absender zum
> zentralen System sind in der Firewall unterbunden.
>
> Das zentrale System bewahrt Protokolldaten [Anzahl] Tage auf. In syslogGate sind angenommene
> Nachrichten [24 Stunden] und abgewiesene [30] Tage einsehbar; das Audit-Log wird [730] Tage
> aufbewahrt. [Rolle] prüft [monatlich] anhand der Übersicht, ob alle Systeme Protokolle liefern.

### Detektion (zu DER.1)

> syslogGate vergleicht das Sendeverhalten jedes Systems mit dessen bisherigem Verhalten und
> weist auf sprunghafte Anstiege, Protokollfehler, neue Nachrichtenklassen, ungewöhnliche
> Uhrzeiten, nicht zugelassene Empfänger und ausbleibende Nachrichten hin. [Rolle] sichtet die
> Hinweise [arbeitstäglich]; eine Zusammenfassung geht täglich per E-Mail an [Verteiler].
> Sicherheitsrelevante Ereignisse werden nach [Meldeweg] weitergegeben. Die inhaltliche
> Auswertung der Protokolle erfolgt in [zentrales System].

### Datensicherung (zu CON.3)

> syslogGate sichert täglich um [02:00] Uhr Datenbank und Einstellungen und hält [sieben]
> Stände vor. [Werkzeug oder Verfahren] überträgt die Sicherungen [täglich] verschlüsselt auf
> [separates Medium, Standort]. Die privaten Schlüssel der TLS-Zertifikate sind nicht
> enthalten und werden unter [Ort] gesondert gesichert. Die Wiederherstellung folgt dem
> Handbuch von syslogGate und wird [halbjährlich] getestet, zuletzt am [Datum].

## Quellen

- [OPS.1.1.5 Protokollierung, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/04_OPS_Betrieb/OPS_1_1_5_Protokollierung_Edition_2023.pdf?__blob=publicationFile)
- [DER.1 Detektion von sicherheitsrelevanten Ereignissen, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/05_DER_Detektion_und_Reaktion/DER_1_Detektion_von_sicherheitsrelevanten_Ereignissen_Edition_2023.pdf?__blob=publicationFile)
- [CON.3 Datensicherungskonzept, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/03_CON_Konzepte_und_Vorgehensweisen/CON_3_Datensicherungskonzept_Edition_2023.pdf?__blob=publicationFile)
- [NET.3.2 Firewall, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/09_NET_Netze_und_Kommunikation/NET_3_2_Firewall_Edition_2023.pdf?__blob=publicationFile)
- [Mindeststandard zur Protokollierung und Detektion von Cyberangriffen](https://www.bsi.bund.de/DE/Themen/Oeffentliche-Verwaltung/Mindeststandards/PDCA/PDCA_node.html)
- [BSI zum Übergang auf Grundschutz++](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Grundschutz-in-der-Informationssicherheit/isms_node.html)
