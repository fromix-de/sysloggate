# syslogGate: Handbuch für Betrieb und Technik

[English](MANUAL.md) | **Deutsch** · [Zurück zur Übersicht](../README.md)

syslogGate ist eine Konfigurationsoberfläche für den Protokolldienst **syslog-ng** auf OpenBSD. Es
verwaltet Freigaben und Filter, erzeugt daraus die Konfiguration von syslog-ng und wertet die
Ergebnisse aus. Empfang, Filterung und Weiterleitung übernimmt ausschließlich syslog-ng.

## Architektur

```
Absender ──► syslog-ng ──► Ziele (RFC 5424, Puffer)
                │
                └► Journal ──► logtail ──► ingest ──► SQLite ◄── web (UI, SSE /events)
                                                                  │
                                                                  ▼
                                                            policy.Applier (Transaktion)
                                                                  │
                          syslogconf: Render ► atomar schreiben ►
                          doas syslog-ng --syntax-only ─(Fehler)► Rollback Dateien + DB
                                                       └(OK)► doas syslog-ng-ctl reload
```

syslog-ng empfängt, filtert und leitet weiter. syslogGate liegt nicht im Nachrichtenweg: Ist
der Dienst `sysloggate` gestoppt, arbeitet syslog-ng mit der letzten Konfiguration weiter.

Das **Journal** (`/var/log/sysloggate/events.log`) enthält je Nachricht eine Zeile mit dem
Ergebnis der Prüfung und den ersten 2048 Byte des Texts. syslogGate liest es für Live-Log,
Statistik und Anomalieerkennung. Es ersetzt kein Archiv; dafür ist das Ziel zuständig.

| Paket | Aufgabe |
|---|---|
| `cmd/sysloggate` | CLI, Verdrahtung, Lebenszyklus, Rechte des Dienstes |
| `internal/config`, `internal/settings` | Werte von syslogGate in `config.yaml` und in den Einstellungen |
| `internal/store` | Tabellen, Abfragen und Migrationen |
| `internal/syslogconf` | Konfiguration von syslog-ng erzeugen, prüfen und laden |
| `internal/policy` | Übernahme einer Änderung nur, wenn syslog-ng sie akzeptiert |
| `internal/journal`, `internal/ingest` | Journal auswerten, speichern, Live-Log versorgen |
| `internal/tlscert` | Zertifikate der Empfänger und Ziele, Helfer mit root-Rechten |
| `internal/profiles` | Filterwerte für gängige Systeme |
| `internal/anomaly`, `internal/notify` | Indikatoren und Ereignisse der Benachrichtigung |
| `internal/redact` | Schwärzen sensibler Daten in der Anzeige |
| `internal/jobs` | Aufbewahrung, ablaufende Freigaben, Prüfung der Zertifikate |
| `internal/delivery` | Stand der Übertragung und gestörte Ziele |
| `internal/report` | Kapitel der Systemdokumentation, Zuordnung zum IT-Grundschutz |
| `internal/shared` | gemeinsamer Stand eines Paares unter gateOS |
| `internal/web`, `internal/locales` | Seiten, Farben, Logo und Texte |

Die gemeinsame Bibliothek `github.com/fromix-de/libgate` wird als eigenes Go-Modul entwickelt.

## Bedienung

### Übersicht

Die Startseite fasst den Zustand in einem Satz zusammen. Darunter stehen:

- die Nachrichten des laufenden Tages je Stunde im Vergleich zu den Vortagen; ein Klick öffnet
  die neuesten Abweisungen,
- die offenen Entscheidungen (unbekannte Quellen und Protokollfehler freigegebener Hosts) und
  die Auffälligkeiten,
- die aktiven Hosts, die ablaufenden Freigaben und die Hinweise zu System und Einstellungen,
  zum Beispiel fehlende Ziele oder ablaufende Zertifikate.

Das Seitenmenü zählt offene Entscheidungen und ablaufende Freigaben. Das Suchfeld (Strg K)
findet Seiten und Einstellungen und sucht im Live-Log und in den Hosts.

### Inbetriebnahme

Solange ein erforderlicher Schritt offen ist, zeigt die Startseite Administratoren statt der
Übersicht eine Checkliste: Ziel und Empfänger einrichten, Firewall einrichten, Absender
umstellen und freigeben. Benachrichtigung und Zertifikat der Weboberfläche sind empfohlen. Die
Regeln der Firewall kann syslogGate nicht prüfen; ein Administrator bestätigt sie, das
Audit-Log hält dies fest. Auch nach der Inbetriebnahme erscheint die Checkliste wieder, wenn
zum Beispiel kein Ziel mehr aktiv ist.

### Live-Log

Das Live-Log hat drei Reiter: *Alle*, *Offen* und *Ignoriert*. Jede Nachricht trägt eines
der folgenden Ergebnisse:

| Ergebnis | Bedeutung |
|---|---|
| angenommen | gültig und an alle aktiven Ziele weitergeleitet |
| unbekannte Quelle | Die Adresse ist nicht freigegeben. |
| falscher Empfänger | Die Gruppe des Hosts darf den Empfänger nicht verwenden. |
| Protokollfehler | Priorität, Format oder Größe entsprechen nicht den Regeln der Gruppe. Der Grund steht darunter. |
| über Ratenlimit | Der Host hat das Ratenlimit der Gruppe überschritten. Das Journal enthält davon höchstens eine Nachricht je Sekunde und Host. |

Bei angenommenen Nachrichten stehen die Ziele und der Stand der Übertragung:

| Stand | Bedeutung |
|---|---|
| übertragen | syslog-ng hat die Nachricht an das Ziel abgeschickt. |
| wird übertragen | Die Nachricht ist gerade eingetroffen. |
| wartet | Das Ziel ist nicht erreichbar oder zu langsam; die Nachricht liegt im Puffer. |
| unsicher | In diesem Zeitraum können Nachrichten verloren gegangen sein, weil der Puffer voll war, das Ziel geändert wurde oder nach einem Neustart von syslog-ng nicht alle angenommenen Nachrichten als gesendet oder wartend gezählt sind. |
| Status unbekannt | syslog-ng liefert keine Zähler. |

syslog-ng zählt je Ziel, nicht je Nachricht. syslogGate liest die Zähler alle 10 Sekunden,
solange Nachrichten unterwegs sind, und leitet den Stand daraus ab. Das ist kein
Zustellnachweis: Syslog kennt keine Empfangsbestätigung, und bei UDP bleibt offen, ob eine
Nachricht ankam. Auch über TCP und TLS können bei einem Verbindungsabbruch die letzten
Nachrichten fehlen.

syslogGate ist kein Archiv. Angenommene Nachrichten liegen in den Zielen; die Datenbank hält
sie standardmäßig 24 Stunden vor (*Einstellungen › Nachrichten*: nicht speichern, 1 Stunde,
24 Stunden, 7 Tage oder so lange wie abgewiesene). Abgewiesene Nachrichten gibt es nur hier,
sie bleiben 30 Tage. Statistik und Auffälligkeiten beruhen auf eigenen Zählern.

Benutzernamen, Passwörter, Token, E-Mail-Adressen, Karten- und Kontonummern erscheinen in der
Weboberfläche geschwärzt, soweit syslogGate sie erkennt. Administratoren können sie für
15 Minuten sichtbar machen; das Audit-Log hält dies fest. Die Erkennung beruht auf üblichen
Schreibweisen und findet nicht alles. Datenbank, Journal, Sicherungen und Ziele enthalten die
Texte unverändert.

Aus dem Live-Log sind folgende Entscheidungen möglich:

- eine unbekannte Quelle mit Alias, Gruppe oder Profil und Gültigkeit freigeben,
- eine unbekannte Quelle ignorieren; sie bleibt blockiert, gilt aber nicht mehr als offen,
- bei einem Formatfehler den Host auf „Toleranz“ stellen,
- bei einer zu großen Nachricht die Maximalgröße der Gruppe anheben,
- einen Protokollfehler als erledigt markieren, etwa nach einer Korrektur am Host; tritt
  derselbe Fehler dort erneut auf, erscheint er wieder als offen.

Abgewiesene Nachrichten werden nur bis zu einer festen Rate aufgezeichnet
(`syslog_ng.rejected_rate` je freigegebenem Host, `syslog_ng.unknown_rate` für alle
unbekannten Quellen zusammen, jeweils 20 je Sekunde). Damit kann eine Flut abgewiesener
Nachrichten die Festplatte nicht füllen. Die Zahlen in Live-Log und Statistik sind in diesem
Fall niedriger als die tatsächliche Zahl.

### Gruppen und Formate

Ein Host gehört genau einer Gruppe an. Die Gruppe legt den Filter fest; das Format kann für
einen einzelnen Host abweichen.

| Format | Angenommen wird |
|---|---|
| RFC 5424 | nur vollständige Nachrichten mit gültigem Kopf und gültigen strukturierten Daten |
| RFC 3164 | nur Nachrichten mit Priorität, Zeitstempel und Hostname im älteren BSD-Format |
| Toleranz | jede Nachricht mit gültiger Priorität; fehlende Kopffelder werden ergänzt |

Maximalgröße, Ratenlimit und die Bereinigung von Steuerzeichen gelten in jedem Format. Jede
weitergeleitete Nachricht enthält im Element `origin` der strukturierten Daten die
IP-Adresse, von der sie empfangen wurde. Das Ziel kann den Absender daran auch dann
erkennen, wenn der Hostname in der Nachricht abweicht.

### Netze freigeben

Unter *Hosts › Netze* gibt ein Administrator ein ganzes Netz (IPv4 /16 bis /31, IPv6 /48 bis /127) frei, auf Wunsch befristet. Das Netz
wird Mitglied einer oder mehrerer Gruppen; Nachrichten aller Adressen darin werden wie die freigegebener
Hosts angenommen und nach den Einstellungen der Gruppe verarbeitet.

- **Vorrang:** Eine Entscheidung zu einer einzelnen Adresse geht vor, auch eine beendete Freigabe und „Ignorieren“. Bei
  mehreren Netzen gilt das kleinste.
- **Ausnahmen:** Eine ausgenommene Adresse nimmt auch kein anderes Netz an. Dafür braucht sie eine eigene Freigabe.
- **Nachvollziehbarkeit:** Die Seite des Netzes zeigt, wer es freigegeben hat und welche Adressen in den letzten 24
  Stunden aktiv waren. Freigabe, Änderung und Ende stehen im Audit-Log.
- **Paketfilter:** Die Freigabe öffnet ihn nicht. Lässt gateOS das Netz nicht vollständig zu, weist die Seite darauf hin.
- **Vorsicht bei UDP:** Der Absender ist fälschbar. Wer eine Adresse des Netzes vortäuscht, kann Nachrichten einschleusen.
  Geben Sie Netze eng frei und bevorzugen Sie TLS mit Clientzertifikat.

### Profile

| Profil | Format | Maximalgröße | Ratenlimit je Host |
|---|---|---|---|
| OpenBSD syslogd | RFC 3164 | 8 KiB | 500/s |
| Linux (rsyslog) | RFC 5424 | 8 KiB | 500/s |
| Linux/Unix (syslog-ng) | RFC 5424 | 8 KiB | 500/s |
| Windows Eventlog (NXLog) | RFC 5424 | 65.535 Byte | 500/s |
| Fortinet FortiGate | Toleranz | 16 KiB | 5000/s |
| Palo Alto Networks | RFC 3164 | 16 KiB | 5000/s |
| Sophos Firewall | Toleranz | 16 KiB | 5000/s |
| Cisco IOS | Toleranz | 8 KiB | 100/s |
| HPE Aruba Networking | Toleranz | 8 KiB | 100/s |
| LANCOM Systems | Toleranz | 8 KiB | 100/s |

Maximalgrößen und Ratenlimits sind Empfehlungen von syslogGate, keine Angaben der
Hersteller. Sie sind an die eigene Umgebung anzupassen. Die Seite *Profile* nennt je System
die erforderliche Einstellung am Absender.

Eigene Profile lassen sich dort anlegen, auch als Kopie eines mitgelieferten Profils. Wird
ein Profil geändert oder gelöscht, behalten bestehende Gruppen ihre Werte.

### Empfang und Ziele

Beide Listen stehen unter *Einstellungen › Netzwerk* und lassen sich nur mit den Rollen
Administrator und Regelverwaltung ändern. Änderungen gehen in den Entwurf und wirken erst nach der Aktivierung.

- **UDP** ist weder verschlüsselt noch bestätigt, und die Absenderadresse ist fälschbar. Die
  Freigabe nach Adresse ist über UDP daher kein sicherer Nachweis der Herkunft. TLS mit
  Clientzertifikat ist vorzuziehen, wo der Absender es unterstützt.
- **TLS** nimmt Verbindungen ab TLS 1.2 an. Verlangt ein Empfänger ein Clientzertifikat,
  muss es von der CA stammen, die unter *Einstellungen › Sicherheit › CA der Absender* hinterlegt ist.
- **Ziele über TLS** werden gegen die Zertifikate des Systems (`/etc/ssl/cert.pem`) oder die
  hinterlegte eigene CA geprüft. Der Name im Zertifikat muss dem eingetragenen Host
  entsprechen.
- **Auswahl je Ziel:** Ab Werk erhält jedes Ziel alle angenommenen Nachrichten. Ein Ziel lässt sich auf
  ausgewählte Gruppen und auf einen Mindest-Schweregrad beschränken, zum Beispiel ein SIEM auf „ab warning“ und
  ein Archiv auf alles. Nachrichten, die zu keinem Ziel passen, zeigt das Live-Log als „nicht weitergeleitet“; sie
  liegen nur für die Aufbewahrungszeit in der Datenbank. Die Seite einer Gruppe nennt ihre Ziele.
- **Puffer:** Ist ein Ziel nicht erreichbar, hält syslog-ng die Nachrichten im Arbeitsspeicher
  und anschließend auf der Festplatte (`/var/spool/sysloggate`) bis zur eingestellten Größe.
  Darüber hinaus gehen Nachrichten verloren; die Einstellungen der Ziele zeigen zugestellte, wartende
  und verlorene Nachrichten. Bei einem Absturz von syslog-ng gehen die Nachrichten im
  Arbeitsspeicher verloren, bei einem regulären Neustart nicht.
  Fällt ein Ziel ohne Abmeldung aus, etwa durch Stromausfall, gelten Nachrichten noch als zugestellt, bis
  die Verbindung abbricht. Das kann einige Minuten dauern; diese Nachrichten sind verloren und
  werden nicht gezählt. Wo das nicht hinnehmbar ist, richten Sie zwei Ziele ein.
- **Gestörte Ziele:** Warten Nachrichten länger als fünf Minuten auf ein Ziel oder können
  Nachrichten verloren gegangen sein, nennt die Übersicht das Ziel und den Beginn, auch wenn
  Nachrichten nicht gespeichert werden. Die
  tägliche E-Mail enthält das Ereignis, sofern es unter *Einstellungen › Benachrichtigung*
  gewählt ist. Mit „Störungen sofort melden“ geht sie zusätzlich sofort hinaus, ebenso das Ende der Störung. Störungen, die beim
  Einschalten schon bestehen, zeigt nur die Übersicht. Auf gateOS
  gehören dazu auch volle Dateisysteme, angehaltene Dienste und ausgefallene Netzwerkkarten.

### Zertifikate

| Verwendung | Aufgabe |
|---|---|
| Serverzertifikat | weist dieses System gegenüber den Absendern aus, nötig für TLS-Empfänger |
| Clientzertifikat | weist dieses System gegenüber Zielen aus, die es verlangen |
| CA der Absender | prüft die Clientzertifikate der Absender |
| CA der Ziele | prüft die Serverzertifikate der Ziele mit eigener CA |

Die Zertifikate stehen unter *Einstellungen › Sicherheit*. Aktionen dort wirken sofort und
gehen nicht in den Entwurf.

Für Server- und Clientzertifikat erzeugt syslogGate Schlüssel und CSR. Die CSR wird
heruntergeladen, von der eigenen PKI signiert und das Zertifikat hochgeladen. Vor dem
Einspielen prüft der Helfer, dass das Zertifikat zum Schlüssel passt.

### Anomalieerkennung

Jeder Indikator vergleicht einen Host mit seinem eigenen bisherigen Verhalten:

| Indikator | Meldet, wenn | Standard |
|---|---|---|
| Sprunghafter Anstieg | ein Host deutlich mehr Nachrichten sendet als im Tagesmittel der Vortage | Faktor 5, mindestens 1000, 7 Tage |
| Anstieg der Protokollfehler | ein Host deutlich mehr fehlerhafte Nachrichten sendet | Faktor 5, mindestens 20, 7 Tage |
| Neue Nachrichtenklasse | ein Host eine Kombination aus Facility und Severity erstmals verwendet | mindestens 5, 30 Tage |
| Ungewöhnliche Uhrzeit | ein Host zu einer Stunde sendet, in der er sonst nie sendet | mindestens 10, 30 Tage |
| Nicht zugelassene Empfänger | ein Host einen Empfänger nutzt, den seine Gruppe nicht verwenden darf | mindestens 1 |
| Verstummte Hosts | ein freigegebener Host nicht mehr sendet | 24 Stunden |

Die Werte stehen unter *Einstellungen › Auffälligkeiten*. Eine Auffälligkeit kann bestätigt
oder stummgeschaltet werden; bei einem Fehlalarm wird der Host vom Indikator ausgenommen.

### Benutzer und Anmeldung

**Rollen.** Ein Konto hat eine oder mehrere feste Rollen; die Rechte addieren sich.

| Rolle | Darf |
|---|---|
| Administrator | alles |
| Systemverwaltung | Netzwerk, Konten, Aktualisierungen, den Zeitplan der Sicherung und die übrigen Einstellungen ändern, aber keine Regeln und Freigaben, und keine Sicherungen erstellen oder herunterladen. Kann nur die Rollen Systemverwaltung, Revision und Betrachter vergeben |
| Regelverwaltung | Gruppen, Profile, Empfänger und Ziele ändern, dazu alles, was „Freigabe“ darf |
| Freigabe | Hosts und offene Anfragen freigeben oder ignorieren |
| Revision | alles lesen, auch Einstellungen, Audit-Log und Systemdokumentation, nichts ändern |
| Betrachter | Übersicht, Live-Log, Hosts, Gruppen und Statistik lesen |

Jeder aktiviert und verwirft im gemeinsamen Entwurf nur Änderungen, zu denen seine Rollen berechtigen. Damit niemand allein alles kann,
vergibt man Systemverwaltung, Regelverwaltung und Revision an verschiedene Personen und verwahrt das Administratorkonto für Notfälle.

**Anmeldung.** Die Anmeldeseite öffnet eine Sitzung. Sie endet mit *Abmelden*, nach 15 Minuten ohne Tätigkeit und
spätestens nach 8 Stunden (einstellbar unter *Einstellungen › Weboberfläche*), außerdem bei einem Neustart des Dienstes und einer Änderung von
Kennwort oder Rolle. Eine offene Seite, die sich selbst aktualisiert, hält die Sitzung nicht offen. Nach fünf
Fehlversuchen für ein Konto von derselben Adresse wächst die Wartezeit bis auf 5 Minuten; dauerhaft gesperrt wird nie. Bei IPv6 zählt
das Netz /64 als eine Adresse. An- und Abmeldungen sowie Fehlversuche stehen im Audit-Log. Skripte mit Basic Auth werden nicht unterstützt.

**Kennwort bestätigen.** Wer ein Konto anlegt, löscht oder dessen Kennwort oder Rollen ändert, gibt dazu das eigene Kennwort an. Ein auf
der Kommandozeile angelegtes Konto steht ebenfalls im Audit-Log.

**Zweiter Faktor.** Ab Werk aus. Jeder Benutzer schaltet ihn unter *Konto* für sich ein: QR-Code mit einer
Authenticator-App (TOTP) lesen, einen Code eingeben, die zehn Notfallcodes sicher ablegen. Danach verlangt die Anmeldung
zusätzlich einen Code, ebenso jede Änderung, die das Kennwort erneut abfragt. Am selben Ort lässt er sich wieder
ausschalten. Die Codes setzen eine richtige Uhrzeit voraus. Sie schützen nicht vor einer gefälschten Anmeldeseite, die
Kennwort und Code sofort weiterverwendet. Bei Verlust von Gerät und Notfallcodes setzt ein anderer Administrator den
Faktor unter *Benutzer* zurück, oder root an der Konsole, im Cluster am aktiven Knoten:

```sh
doas -u _sysloggate sysloggate -config /etc/sysloggate/config.yaml -reset-second-factor NAME
```

**Verzeichnisdienst.** Unter *Einstellungen › Verzeichnisdienst* melden sich Benutzer mit ihrem Konto aus Active
Directory oder einem anderen LDAP-Verzeichnis an, ausschließlich über LDAPS mit geprüfter Zertifizierungsstelle. Je eine
Gruppe bestimmt jede Rolle; wer in mehreren Gruppen ist, erhält alle ihre Rollen, ohne Gruppe gibt es keinen Zugang. Ein Dienstkonto ist nicht nötig.
Ist der Verzeichnisdienst eingerichtet, bietet die Anmeldeseite die Wahl zwischen *Lokales Konto* und
*Verzeichnisdienst*; ohne ihn entfällt sie. Lokale Benutzer bleiben gültig, auch wenn das Verzeichnis ausfällt.
Trägt ein Verzeichnisbenutzer den Namen eines lokalen Benutzers, wird er abgewiesen. Eine Sperre oder ein Gruppenwechsel im
Verzeichnis wirkt bei der nächsten Anmeldung, spätestens nach der längsten Dauer der Sitzung. Benutzer aus dem Verzeichnis erhalten kein
Systemkonto. Nach dem Aktivieren die Anmeldung mit *Prüfen* testen; der Paketfilter von gateOS braucht dafür einige Sekunden.
Im Cluster ist die erste Anmeldung eines Verzeichnisbenutzers nur am aktiven Knoten möglich.

### Audit-Log

Das Audit-Log enthält alle Änderungen über die Weboberfläche und die Vorgänge des Systems. Es
lässt sich nach Zeitraum und Benutzer filtern; die Auswahl kann als PDF exportiert werden
(höchstens 10.000 Einträge). Der Export selbst wird als `audit.export` mit Filter und
SHA-256-Prüfsumme der Datei erfasst.

Jeder Eintrag steht zusätzlich als Zeile `msg=audit` im Betriebslog (syslog, `daemon.info`). Leitet
das System seine Protokolle an einen Syslog-Server weiter, liegt dort eine unabhängige Kopie.

Einträge bleiben standardmäßig 730 Tage erhalten (*Einstellungen › Aufbewahrung*, mindestens 90,
0 = unbegrenzt). Die Bereinigung läuft täglich und wird als `audit.prune` vermerkt, eine
Änderung der Frist als `audit.retention`. Der jüngste Eintrag zu einer Änderung der Freigaben
bleibt immer erhalten, weil die Systemdokumentation dessen Datum nennt.

### Systemdokumentation

*Einstellungen › Dokumentation* erzeugt ein PDF, nur für Administratoren. Es beschreibt Aufgabe und Datenschutz von
syslogGate, die Gruppen mit ihren Filterregeln, die freigegebenen Hosts, die Empfänger, die
Ziele und die Zertifikate und ordnet die Angaben dem IT-Grundschutz-Kompendium (Edition 2023)
zu. Auf gateOS kommen Netz, Regelwerk, Konten, Dienste und Konfigurationsdateien hinzu. Das
Audit-Log enthält zu jedem Export die SHA-256-Prüfsumme der Datei; ein vorgelegtes Dokument
lässt sich damit prüfen:

```sh
sha256 system-documentation-*.pdf
```

### Sicherung und Wiederherstellung

Eine Sicherung ist ein `tar.gz`-Archiv mit Datenbank, `config.yaml`, `settings.yaml` und
`MANIFEST.txt`. *Einstellungen › Sicherung* stellt sie zum Download bereit; zusätzlich legt
syslogGate jede Nacht eine Sicherung unter `/var/db/sysloggate-backups` an. Sie liegt auf
demselben System und sollte regelmäßig auf ein anderes System kopiert werden.

Die privaten Schlüssel der TLS-Zertifikate sind nicht enthalten, weil der Dienst sie nicht
lesen kann. Sie liegen unter `/etc/syslog-ng/sysloggate-tls` und sind gesondert zu sichern.

Wiederherstellung auf dem System, als root:

```sh
rcctl stop sysloggate
mkdir -p /tmp/restore
tar -xzf sysloggate-backup-*.tar.gz -C /tmp/restore
install -o _sysloggate -g _sysloggate -m 0640 /tmp/restore/sysloggate.db /var/db/sysloggate/sysloggate.db
rm -f /var/db/sysloggate/sysloggate.db-wal /var/db/sysloggate/sysloggate.db-shm
install -o root -g _sysloggate -m 0640 /tmp/restore/config.yaml /etc/sysloggate/config.yaml
install -o _sysloggate -g _sysloggate -m 0640 /tmp/restore/settings.yaml /etc/sysloggate/settings/settings.yaml
rcctl start sysloggate
```

Beim Start schreibt syslogGate die Konfiguration von syslog-ng aus der Datenbank neu.

## Betrieb auf gateOS

Das Installationsmedium richtet gateOS und syslogGate gemeinsam ein. Der Installer fragt die
Rollen der Netzwerkkarten, die Adressen, das Administratorkonto und die Netze der Absender ab;
Einzelheiten stehen im
[Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#installation).

- **Empfang:** Ein Empfänger gilt mit der Adresse `0.0.0.0` auf der internen Netzwerkkarte. Für
  Absender mit IPv6 legen Sie einen zweiten Empfänger mit der Adresse `::` an. Der
  Paketfilter lässt die Ports der aktiven Empfänger nur für die zugelassenen Netze zu und folgt
  jeder Änderung in der Weboberfläche. Port 514 (UDP und TCP) wird fest auf Port 5514
  umgeleitet; für Geräte, die nur an 514 senden, genügt ein Empfänger auf Port 5514.
- **Weiterleitung:** Ausgehend sind für syslog-ng nur die Adressen und Ports der aktiven Ziele
  erlaubt. Übernimmt der Paketfilter eine Änderung nicht, meldet es die Übersicht. Ein Ziel
  mit Hostnamen erreicht syslog-ng über dessen IPv4-Adresse; für ein Ziel, das nur IPv6
  spricht, tragen Sie die IPv6-Adresse ein.
- **System:** Netz, Zugriffslisten, Systemkonten, Sicherung und Aktualisierungen stehen unter
  *Einstellungen* in der Weboberfläche und an der Konsole mit `gatectl` zur Verfügung.

### Hochverfügbarkeit

Zwei Knoten bilden ein Paar mit gemeinsamen Adressen. Die Kopplung beschreibt das Handbuch von
gateOS. Abgeglichen werden Gruppen, Hosts, Profile, Empfänger, Ziele, Einstellungen,
Weboberflächenkonten, ignorierte Quellen sowie die Zertifikate und Schlüssel der
TLS-Verbindungen. Empfänger müssen dafür die Adresse `0.0.0.0` oder `::` verwenden, damit sie
auf beiden Knoten gelten.

Nicht abgeglichen werden Live-Log, Statistik, Audit-Log und die Puffer der Ziele. Daraus folgt:

- Fällt ein Knoten aus, übernimmt der andere die gemeinsame Adresse. Nachrichten im Puffer des
  ausgefallenen Knotens bleiben dort und werden erst nach dessen Rückkehr gesendet.
- Während der Übernahme gehen über UDP gesendete Nachrichten verloren. Bei TCP und TLS bauen
  die Absender die Verbindung neu auf; dabei können ebenfalls Nachrichten fehlen.
- Jeder Knoten zeigt nur die Nachrichten, die er selbst empfangen hat.

## Installation auf OpenBSD

Diese Anleitung gilt für ein eigenes physisches oder virtuelles System. Bau aus dem Quelltext: [Build](#build).

Während der Installation ist Internetzugang erforderlich.

```sh
base=https://github.com/fromix-de/sysloggate/releases/latest/download
ftp -o install.sh $base/install.sh
ftp -o SHA256.sig $base/SHA256.sig
signify -C -p /etc/signify/fromix-sysloggate-1.pub -x SHA256.sig install.sh
less install.sh
doas ksh install.sh
```

Unterstützt wird OpenBSD 8.0 auf amd64. Auf anderen Versionen bricht das Skript mit einem
Hinweis ab; `doas env FORCE=yes ksh install.sh` installiert dennoch. Eine Aktualisierung
erfolgt mit denselben Befehlen wie die Installation; Einstellungen, Datenbank und Zertifikate
bleiben erhalten.

### Ablauf des Skripts

- Es prüft System, Architektur und OpenBSD-Version und lädt das aktuelle Release, sofern es
  nicht aus einem entpackten Release-Paket gestartet wurde. Es prüft die
  signify-Signatur (`SHA256.sig`) mit `/etc/signify/fromix-sysloggate-1.pub`; ohne den Schlüssel
  oder bei ungültiger Signatur bricht es ab. Den Schlüssel einmalig installieren und seinen
  Fingerabdruck über einen zweiten Kanal mit FROMIX abgleichen.
- Es installiert das Paket `syslog-ng`, falls es fehlt.
- Bei einer Aktualisierung stoppt es den Dienst und sichert den bisherigen Stand nach
  `/var/backups/sysloggate`. Dieses Archiv enthält die privaten TLS-Schlüssel und ist nur für
  root lesbar.
- Eine Aktualisierung bricht es vor jeder Änderung ab, wenn ein aktiver Empfänger einen Port
  unter 1024 hat (siehe [Firewall](#firewall)).
- Es legt die Konten `_sysloggate` (Dienst und Weboberfläche) und `_syslogng` (syslog-ng) sowie
  die Verzeichnisse an:

  | Pfad | Besitzer, Modus | Inhalt |
  |---|---|---|
  | `/etc/sysloggate` | root, 0750 | `config.yaml`; die Einstellungen in `settings/` |
  | `/var/db/sysloggate` | `_sysloggate`, 0750 | Datenbank, Zertifikat der Weboberfläche |
  | `/etc/syslog-ng/conf.d` | `_sysloggate`, 0755 | erzeugte Konfiguration |
  | `/etc/syslog-ng/sysloggate` | `_sysloggate`, 0755 | Adresslisten der Gruppen |
  | `/etc/syslog-ng/sysloggate-tls` | root:_syslogng, 0750 | Schlüssel und Zertifikate, für syslog-ng nur lesbar |
  | `/var/log/sysloggate` | root:_sysloggate, 0751 | Journal; die Datei gehört `_syslogng` |
  | `/var/spool/sysloggate` | `_syslogng`, 0700 | Puffer der Ziele |
  | `/var/db/sysloggate-ng` | `_syslogng`, 0700 | Zustand und Steuer-Socket von syslog-ng |

- Bei einer Neuinstallation fragt es Adresse und Port der Weboberfläche, den Umgang mit der
  vorhandenen `syslog-ng.conf` und das Administratorkonto ab.
- Es trägt in `/etc/doas.conf` exakt folgende Regeln ein und prüft die Datei mit `doas -C`:

  ```
  permit nopass _sysloggate as _syslogng cmd /usr/local/sbin/syslog-ng args --syntax-only -f /etc/syslog-ng/syslog-ng.conf
  permit nopass _sysloggate as _syslogng cmd /usr/local/sbin/syslog-ng-ctl args reload --control=/var/db/sysloggate-ng/syslog-ng.ctl
  permit nolog nopass _sysloggate as _syslogng cmd /usr/local/sbin/syslog-ng-ctl args stats --control=/var/db/sysloggate-ng/syslog-ng.ctl
  permit nopass _sysloggate as root cmd /usr/local/bin/sysloggate args -config /etc/sysloggate/config.yaml tls status
  permit nopass _sysloggate as root cmd /usr/local/bin/sysloggate args -config /etc/sysloggate/config.yaml tls csr
  permit nopass _sysloggate as root cmd /usr/local/bin/sysloggate args -config /etc/sysloggate/config.yaml tls install
  permit nopass _sysloggate as root cmd /usr/local/bin/sysloggate args -config /etc/sysloggate/config.yaml tls discard
  permit nopass _sysloggate as root cmd /usr/local/bin/sysloggate args -config /etc/sysloggate/config.yaml tls trust
  ```

- Es ersetzt `syslog-ng.conf` durch die Vorlage `syslog-ng.conf.example` (Sicherung
  `syslog-ng.conf.bak`) oder behält die vorhandene Datei. Sie benötigt dann die Zeile
  `@include "/etc/syslog-ng/conf.d/sysloggate.conf"`.
- Es ergänzt `/etc/newsyslog.conf`: Das Journal wird ab 100 MB rotiert, drei Archive bleiben
  erhalten.
- Es schaltet den Dienst `syslog_ng` des Pakets ab, der syslog-ng als root startet. An seine
  Stelle tritt `sysloggate_ng` mit dem Konto `_syslogng`.
- Es aktiviert und startet `sysloggate_ng` und `sysloggate` und nennt den SHA-256-Fingerabdruck
  des Zertifikats der Weboberfläche zum Abgleich im Browser.

Ohne Terminal gelten die Standardwerte oder die Variablen `WEB_ADDRESS`, `WEB_PORT`,
`SYSLOG_CONF_ACTION` (`replace` oder `keep`) und `ADMIN_USER`, übergeben mit
`doas env NAME=wert ksh install.sh`. Das Administratorkonto wird in diesem Fall über die
Kommandozeile angelegt:

```sh
su -s /usr/local/bin/sysloggate _sysloggate -config /etc/sysloggate/config.yaml -create-user admin -role admin
```

### Verhältnis zum syslogd des Basissystems

Die lokalen Logs des Systems verarbeitet weiterhin der syslogd von OpenBSD. Die Vorlage für
syslog-ng liest deshalb weder `/dev/log` noch die Quelle `openbsd()`. Beide Dienste laufen
nebeneinander.

syslogd belegt den UDP-Port 514, sobald `/etc/syslog.conf` ein Ziel über UDP enthält. Die
Empfänger von syslogGate verwenden nur Ports ab 1024 und sind davon nicht betroffen.

### Firewall

`install.sh` ändert `pf.conf` nicht. Die Ports der Empfänger sind für die Netze der Absender
freizugeben, die Weboberfläche nur für das Verwaltungsnetz. Beispiel:

```
pass in on egress proto tcp from 192.0.2.0/24 to port 6514
pass in on egress proto tcp from 198.51.100.0/24 to port 8443
```

syslog-ng läuft ohne root-Rechte und kann keine Ports unter 1024 öffnen. Für Geräte, die fest
an Port 514 senden, leitet PF die Verbindungen auf den Port des Empfängers um. Die Adresse des
Absenders bleibt dabei erhalten. Beispiel für einen Empfänger auf 192.0.2.10, Port 5514:

```
pass in on egress proto udp from 192.0.2.0/24 to 192.0.2.10 port 514 rdr-to 192.0.2.10 port 5514
pass in on egress proto tcp from 192.0.2.0/24 to 192.0.2.10 port 514 rdr-to 192.0.2.10 port 5514
```

Der Protokollbruch wirkt nur, wenn die Absender das auswertende System nicht zusätzlich
direkt erreichen. Dies ist in der Firewall zwischen beiden Netzen sicherzustellen.

### Weboberfläche

syslogGate stellt die Weboberfläche über HTTPS bereit und erzeugt beim ersten Start ein
selbstsigniertes Zertifikat. *Einstellungen › Weboberfläche* zeigt es an und ersetzt es durch
ein Zertifikat der eigenen PKI; dort werden auch Adresse und Port geändert. Soll relayd das
Zertifikat übernehmen, siehe `deploy/relayd.conf.example`.

Für die tägliche E-Mail muss der smtpd von OpenBSD laufen. syslogGate übergibt E-Mails ohne
Anmeldung an `127.0.0.1:25` (`mail.smtp`).

## Build

Die gemeinsamen Pakete stammen aus [libgate](https://github.com/fromix-de/libgate). Ein Release
legt deren Version in `go.mod` fest. Für die gemeinsame Entwicklung beide Repositories
nebeneinander ablegen und mit einem Go-Workspace (`go.work`) verbinden.

Voraussetzung ist Go 1.27 oder neuer. Ein C-Compiler wird nicht benötigt.

```sh
cp "$(go list -m -f '{{.Dir}}' github.com/fromix-de/libgate)/release/install-lib.sh" deploy/ &&
go vet ./... && go test ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 govulncheck ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o deploy/sysloggate ./cmd/sysloggate
```

`deploy/install.sh` installiert die Binary aus demselben Verzeichnis. Unter Windows erzeugt
`.\build.ps1 -Version 1.0.0` das Release-Paket mit der Prüfsummenliste `SHA256` in
`build\release`; der Text der Version steht in `release-notes`. Auf dem getrennten
OpenBSD-Signierrechner signiert `ksh sign-release.ksh /pfad/fromix-sysloggate-1.sec` die Liste; das Skript liegt in
`libgate` unter `release`, der öffentliche Schlüssel neben dem geheimen.
`SHA256.sig` wird mit veröffentlicht.

## Sicherheit

- **Eingaben:** Jeder Wert, der in die Konfiguration von syslog-ng gelangt, wird beim
  Speichern und beim Erzeugen der Datei gegen strikte Muster geprüft. Nachrichtentexte
  gelangen nie in die Konfiguration. Im Journal sind sie kodiert, in der Oberfläche maskiert.
- **Schlüssel:** Der Dienst hat keinen direkten Zugriff auf die privaten Schlüssel. Ein Helfer mit
  root-Rechten, festen Argumenten und begrenzter Eingabe erzeugt und installiert sie.
- **Web:** HTTPS ab TLS 1.2, strikte Content Security Policy ohne Inline-Code. Alle Ressourcen liefert syslogGate
  selbst aus.
  - Anmeldeseite mit Sitzung im Cookie `__Host-session` (`Secure`, `HttpOnly`, `SameSite=Strict`); der Server speichert nur
    den Hash der Kennung. Kennwörter mit bcrypt. Unbekannte Benutzer werden gegen einen Dummy-Hash geprüft, die Zahl
    paralleler Prüfungen ist begrenzt, Fehlversuche werden verzögert, je Konto mit wachsender Wartezeit.
  - Einmalcodes nach RFC 6238 je Konto, jeder nur einmal gültig; Notfallcodes nur als Hash. Das Geheimnis der Einmalcodes liegt
    lesbar in der Datenbank. Die Knoten eines Clusters gleichen gebrauchte Codes nicht ab: Ein Code ist am anderen Knoten kurz ein zweites Mal gültig.
  - CSRF-Token je Sitzung.
- **Prozess:** Der Dienst verweigert den Start als root. `unveil` gibt nur die benötigten
  Pfade frei, `pledge` erlaubt nur `stdio rpath wpath cpath fattr flock inet proc exec`.
- **Externe Programme** werden mit expliziter Argumentliste aufgerufen, nie über eine Shell.
- **syslog-ng** läuft als `_syslogng` ohne root-Rechte, ebenso die Prüfung der Konfiguration
  und die Steuerbefehle. Als root führt der Dienst nur den Helfer für Zertifikate aus.
- **Restrisiko (systembedingt):** `_sysloggate` darf eine Datei schreiben, die syslog-ng
  einliest. Wer den Webprozess kompromittiert, kann folglich Konfiguration einschleusen und
  als `_syslogng` handeln: Nachrichten mitlesen, verfälschen oder umleiten und die privaten
  TLS-Schlüssel lesen. root-Rechte erhält er auf diesem Weg nicht. Dem wirken die Prüfung der Eingaben,
  pledge und unveil sowie die Beschränkung der Weboberfläche auf das Verwaltungsnetz entgegen.
- **Datenschutz:** Journal, Datenbank und Puffer enthalten Nachrichtentexte und damit
  möglicherweise personenbezogene Daten. Die Datenbank hält angenommene
  Nachrichten standardmäßig 24 Stunden und abgewiesene 30 Tage vor; Archive des Journals löscht newsyslog.

## Prüfstand

Als Appliance geprüft im Labor mit VirtualBox:

- Installation vom Medium, erster Start mit allen Korrekturen von OpenBSD, Neustart
- Empfang über UDP, TCP und TLS (auch mit Clientzertifikat), Umleitung von Port 514, RFC 3164 und RFC 5424
- Erkennen, Freigeben, Ignorieren, Befristen, Größen- und Ratenbegrenzung, Bindung an Empfänger
- Weiterleitung über TCP und TLS mit eigener CA und Clientzertifikat, Puffer bei Ausfall des Ziels und über einen
  Neustart, Warnung bei gestörtem Ziel
- Paar aus zwei Knoten: Kopplung, Abgleich, geplanter Wechsel ohne Verlust, Ausfall des Masters und Rückkehr
- Gesamtsicherung und Wiederherstellung, Rotation des Journals, Systemseiten, SNMPv3, Systemdokumentation

Ohne gateOS wurden auf OpenBSD 8.0 zusätzlich Installation und Aktualisierung mit `install.sh` geprüft.

Nicht geprüft sind der Betrieb auf eigener Hardware, Last- und Dauerbetrieb und der Abruf eines Releases aus dem
Internet.
