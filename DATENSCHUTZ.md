# Datenschutz: Mustervorlagen für den Einsatz von syslogGate

Protokolldaten enthalten regelmäßig personenbezogene Daten, etwa IP-Adressen und
Benutzernamen. Dieses Dokument enthält die technischen Angaben zu syslogGate und zwei Vorlagen:

1. [Eintrag in das Verzeichnis von Verarbeitungstätigkeiten](#vorlage-1-eintrag-in-das-verzeichnis-von-verarbeitungstätigkeiten) (Art. 30 DSGVO)
2. [Vorprüfung und Datenschutz-Folgenabschätzung](#vorlage-2-vorprüfung-und-datenschutz-folgenabschätzung) (Art. 35 DSGVO)

> [!IMPORTANT]
> Die Vorlagen sind eine Arbeitshilfe und keine Rechtsberatung. Verantwortlich ist die Stelle,
> die syslogGate betreibt. Stimmen Sie den Einsatz mit Ihrer oder Ihrem
> Datenschutzbeauftragten und, soweit Beschäftigtendaten betroffen sind, mit der
> Personalvertretung ab. Angaben in eckigen Klammern sind zu ersetzen.

## Technische Angaben

syslogGate ist eine Konfigurationsoberfläche für den Protokolldienst syslog-ng auf OpenBSD.
Empfang, Filterung und Weiterleitung übernimmt syslog-ng, syslogGate erzeugt dessen Konfiguration
und wertet die Ergebnisse aus.

syslogGate läuft vollständig auf Ihrem System. Es überträgt keine Daten an FROMIX oder an
Dritte. Empfänger der Protokolldaten sind allein die Ziele, die Sie eintragen. Daneben fragt es
den von Ihnen eingestellten DNS-Server nach den Namen der Absender und übergibt die optionale
tägliche E-Mail an den lokalen Maildienst.

### Speicherorte und Fristen

| Daten | Inhalt | Löschung in der Voreinstellung |
|---|---|---|
| Angenommene Nachrichten | Zeit, IP-Adresse und Name des Absenders, bis zu 2048 Byte des Nachrichtentexts | nach 24 Stunden; einstellbar von „nicht speichern“ bis zur Frist der abgewiesenen Nachrichten |
| Abgewiesene Nachrichten | wie oben | nach 30 Tagen, einstellbar |
| Statistik | stündliche Anzahl je IP-Adresse des Absenders, kein Text | nach 365 Tagen, einstellbar |
| Audit-Log | Benutzername, IP-Adresse des Arbeitsplatzes, Aktion, Zeitpunkt; auch An- und Abmeldungen | nach 730 Tagen, einstellbar ab 90 Tagen oder unbegrenzt; der jüngste Eintrag zu den Freigaben bleibt |
| Journal und seine Archive | wie Nachrichten | **nach Größe, nicht nach Zeit:** Wechsel ab 100 MB, drei Archive. Bei geringem Aufkommen können Einträge lange erhalten bleiben. |
| Puffer der Ziele | vollständige Nachrichten | nach der Übertragung an das Ziel |
| Nächtliche Sicherungen | Datenbank und Einstellungen | der achte Stand ersetzt den ältesten, einstellbar |
| Sicherungen bei Aktualisierung | Datenbank, Einstellungen, TLS-Schlüssel | **keine automatische Löschung**, `/var/backups/sysloggate` |

Die beiden hervorgehobenen Speicherorte sind im Löschkonzept gesondert zu regeln: das Journal
über eine zeitbasierte Regel in `/etc/newsyslog.conf`, die Sicherungen durch regelmäßiges
Entfernen. Sicherungen enthalten Nachrichten auch dann noch, wenn sie in der Datenbank bereits
gelöscht sind.

### Schutzmaßnahmen des Produkts

| Maßnahme | Wirkung | Grenze |
|---|---|---|
| Schwärzung | Benutzernamen, Kennwörter, Token, E-Mail-Adressen, Karten- und Kontonummern erscheinen in der Oberfläche verdeckt. | Erkennt übliche Schreibweisen, nicht alles. IP-Adressen bleiben sichtbar. Gespeicherte und weitergeleitete Daten sind ungeschwärzt. |
| Aufdecken nur für Administratoren | auf 15 Minuten begrenzt, im Audit-Log vermerkt | kein Vier-Augen-Prinzip |
| Rollen | Sechs Rollen mit abgestuften Rechten, persönliche Konten | Anmeldung mit Benutzername und Kennwort, auf Wunsch über das eigene Verzeichnis (LDAPS); der zweite Faktor ist je Konto einschaltbar, ab Werk aus |
| Verschlüsselte Übertragung | Weboberfläche über HTTPS, Protokolldaten auf Wunsch über TLS | UDP und TCP ohne TLS sind unverschlüsselt. |
| Minimale Rechte: Weboberfläche und syslog-ng laufen mit getrennten Konten ohne root-Rechte | begrenzt die Folgen eines Angriffs | Datenträger und Sicherungen sind nicht verschlüsselt. |

---

## Vorlage 1: Eintrag in das Verzeichnis von Verarbeitungstätigkeiten

| Angabe nach Art. 30 Abs. 1 DSGVO | Eintrag |
|---|---|
| **Bezeichnung** | Protokollierung von IT-Systemen und Weiterleitung an die zentrale Auswertung (syslogGate) |
| **Verantwortlicher** (a) | [Institution, Anschrift, Kontakt, Vertretung] |
| **Datenschutzbeauftragte Person** (a) | [Name, Kontakt] |
| **Zwecke** (b) | Gewährleistung der Informationssicherheit: Erkennen und Aufklären von Störungen, Fehlern und Angriffen; Nachweis von Änderungen an der Protokollierung. Keine Verwendung zur Leistungs- oder Verhaltenskontrolle. |
| **Rechtsgrundlage** (ergänzend) | [Von der verantwortlichen Stelle zu bestimmen. Öffentliche Stellen prüfen insbesondere Art. 6 Abs. 1 Buchst. c und e DSGVO in Verbindung mit Landesrecht und den Vorgaben zur Informationssicherheit.] |
| **Betroffene Personen** (c) | Beschäftigte, Administratoren; gegebenenfalls Bürgerinnen und Bürger sowie Externe, deren Verbindungen protokolliert werden |
| **Datenkategorien** (c) | IP-Adressen, Hostnamen, Zeitpunkte, Benutzerkennungen, Inhalte der Systemmeldungen; für Nutzende von syslogGate zusätzlich Benutzername und ausgeführte Aktionen |
| **Empfänger** (d) | IT-Betrieb; [Betreiber des zentralen Systems]; im Einzelfall [Informationssicherheitsbeauftragte, Strafverfolgung]; [Auftragsverarbeiter] |
| **Übermittlung in Drittländer** (e) | Durch syslogGate keine. [Für das zentrale System prüfen.] |
| **Löschfristen** (f) | Angenommene Nachrichten [24 Stunden], abgewiesene [30 Tage], Statistik [365 Tage], Audit-Log [730 Tage], Journal [Regelung], Sicherungen [Regelung], zentrales System [Frist] |
| **Technische und organisatorische Maßnahmen** (g) | Freigabe je Absender, Schwärzung sensibler Daten, Rollen, Audit-Log, HTTPS, [TLS-Transport], Zugriff nur aus dem Verwaltungsnetz, [Verschlüsselung der Datenträger und Sicherungen], [weitere] |
| **Stand** | [Datum, Bearbeitung, nächste Überprüfung] |

---

## Vorlage 2: Vorprüfung und Datenschutz-Folgenabschätzung

### Schritt 1: Ist eine Folgenabschätzung nötig?

Sie ist nötig, wenn die Verarbeitung voraussichtlich ein hohes Risiko für die Betroffenen
bedeutet (Art. 35 Abs. 1 DSGVO). Dokumentieren Sie das Ergebnis auch dann, wenn Sie sie
verneinen.

| Prüffrage | Antwort | Hinweis |
|---|---|---|
| Steht die Verarbeitung auf der Liste der zuständigen Aufsichtsbehörde (Art. 35 Abs. 4)? | [ja/nein] | Maßgeblich ist die Liste Ihrer Aufsichtsbehörde für öffentliche Stellen. Die Liste der Datenschutzkonferenz (Version 1.1) gilt für den nicht-öffentlichen Bereich. |
| Werden Daten über das Verhalten von Beschäftigten umfangreich verarbeitet und könnten zur Bewertung ihrer Arbeit dienen? | [ja/nein] | Nr. 8 der genannten Liste nennt als Beispiel die zentrale Aufzeichnung von Aktivitäten am Arbeitsplatz, um unerwünschtes Verhalten zu erkennen. |
| Werden besondere Kategorien personenbezogener Daten umfangreich verarbeitet (Art. 35 Abs. 3 Buchst. b)? | [ja/nein] | etwa Protokolle aus Fachverfahren des Gesundheits- oder Sozialbereichs |
| Werden Protokolle aus vielen Quellen im zentralen System zu Profilen einzelner Personen verknüpft? | [ja/nein] | betrifft vor allem das auswertende System |
| **Ergebnis** | [erforderlich / nicht erforderlich, weil …] | Rat der oder des Datenschutzbeauftragten: [Datum, Votum] |

### Schritt 2: Beschreibung der Verarbeitung (Art. 35 Abs. 7 Buchst. a)

> Die IT-Systeme von [Institution] senden Protokollnachrichten an syslogGate. Es prüft
> Herkunft, Format, Größe und Menge, speichert die Nachrichten für die Anzeige befristet und
> leitet gültige Nachrichten an [zentrales System] weiter. Zugriff auf die Oberfläche haben
> [Anzahl und Rolle der Personen]. Zweck ist die Informationssicherheit.

### Schritt 3: Notwendigkeit und Verhältnismäßigkeit (Buchst. b)

| Frage | Vorschlag |
|---|---|
| Warum ist die Verarbeitung nötig? | Angriffe und Störungen lassen sich ohne Protokolle weder erkennen noch aufklären. [Ergänzen] |
| Geht es mit weniger Daten? | Angenommene Nachrichten nur 24 Stunden oder gar nicht in syslogGate speichern; Protokollumfang auf den Absendern begrenzen. [Entscheidung] |
| Sind die Fristen angemessen? | [Begründung je Frist] |
| Wie werden Betroffene informiert? | [Datenschutzhinweise, Dienstvereinbarung] |

### Schritt 4: Risiken und Maßnahmen (Buchst. c und d)

Die Bewertung hängt von Ihrer Umgebung ab und ist deshalb offen gelassen.

| Risiko | Maßnahmen im Produkt | Maßnahmen bei Ihnen | Restrisiko |
|---|---|---|---|
| Kontrolle von Verhalten oder Leistung Beschäftigter | Schwärzung, protokolliertes Aufdecken | Dienstvereinbarung, Zweckbindung, Prüfung des Audit-Logs | [gering/mittel/hoch] |
| Unbefugte Einsicht | Rollen, HTTPS, strikte Rechte | Zugriff nur aus dem Verwaltungsnetz, persönliche Konten, Verschlüsselung der Datenträger | [ ] |
| Mitlesen bei der Übertragung | TLS für Empfang und Ziele | TLS einrichten, UDP vermeiden | [ ] |
| Zugangsdaten in Nachrichten | Schwärzung in der Anzeige | Absender so einstellen, dass keine Zugangsdaten protokolliert werden | [ ] |
| Zu lange Speicherung | automatische Löschung in der Datenbank | Regelung für Journal, Sicherungen und zentrales System | [ ] |
| Verfälschte oder fehlende Protokolle belasten Unbeteiligte | Freigabe je Absender, Anzeige von Verlusten und verstummten Systemen | TLS mit Clientzertifikat, da Absenderadressen bei UDP fälschbar sind | [ ] |

### Schritt 5: Ergebnis

| | |
|---|---|
| Verbleibendes Risiko | [vertretbar / hoch; bei hohem Restrisiko Aufsichtsbehörde nach Art. 36 DSGVO konsultieren] |
| Stellungnahme Datenschutz | [Datum, Name] |
| Beteiligung Personalvertretung | [Datum, Ergebnis] |
| Freigabe durch die verantwortliche Stelle | [Datum, Name] |
| Nächste Überprüfung | [Datum oder Anlass] |

## Quellen

- [Art. 30 DSGVO](https://dsgvo-gesetz.de/art-30-dsgvo/) und [Art. 35 DSGVO](https://dsgvo-gesetz.de/art-35-dsgvo/)
- [Datenschutzkonferenz: Anwendungshinweise](https://www.datenschutzkonferenz-online.de/anwendungshinweise.html) mit der Liste nach Art. 35 Abs. 4 DSGVO
- [Standard-Datenschutzmodell](https://www.datenschutz-mv.de/datenschutz/datenschutzmodell/) mit dem Baustein 43 „Protokollieren“
