# syslogGate: Handbuch für Betrieb und Technik

[English](MANUAL.md) | **Deutsch** · [Zurück zur Übersicht](../README.md)

syslogGate ist eine Konfigurationsoberfläche für den Protokolldienst **syslog-ng** auf OpenBSD. Es
verwaltet Freigaben und Filter, erzeugt daraus die Konfiguration von syslog-ng und wertet die
Ergebnisse aus. Empfang, Filterung und Weiterleitung übernimmt ausschließlich syslog-ng.

**Neu hier?** Der [Schnelleinstieg](#schnelleinstieg) führt in sieben Schritten zur ersten weitergeleiteten Nachricht. Alle
weiteren Kapitel sind zum Nachschlagen gedacht.

| Kapitel | Inhalt |
|---|---|
| **[Schnelleinstieg](#schnelleinstieg)** | Vom Installationsmedium zur ersten weitergeleiteten Nachricht |
| **[Bedienung](#bedienung)** | Jede Seite der Weboberfläche |
| · Tägliche Arbeit | [Übersicht](#übersicht), [Auffälligkeiten](#auffälligkeiten), [Live-Log](#live-log), [Hosts](#hosts), [Gruppen](#gruppen-und-formate), [Netze](#netze-freigeben), [Profile](#profile) |
| · Auswertung | [Statistik](#statistik), [Audit-Log](#audit-log), [Systemdokumentation](#systemdokumentation-pdf) |
| · Einrichtung | [Empfang und Ziele](#empfang-und-ziele), [Zertifikate](#zertifikate), [Einstellungen](#einstellungen), [Änderungen aktivieren](#änderungen-prüfen-und-aktivieren), [Benutzer](#benutzer-und-anmeldung), [Benachrichtigung](#tägliche-benachrichtigung), [Sicherung](#sicherung-und-wiederherstellung) |
| **[Betrieb auf gateOS](#betrieb-auf-gateos)** | Paketfilter, [Hochverfügbarkeit](#hochverfügbarkeit), [Aktualisierung](#aktualisierung), [SNMP](#überwachung-mit-snmp) |
| **[Systemanforderungen](#systemanforderungen)**, **[Installation](#installation-auf-openbsd)** | Größe, Installation ohne gateOS, Firewall |
| **[Fehlersuche](#fehlersuche)** | Häufige Beobachtungen und ihre Ursachen |
| **[Architektur](#architektur)**, **[Sicherheit](#sicherheit)** | Aufbau, Rechte, Restrisiken |
| **[Build](#build)**, **[Prüfstand](#prüfstand)** | Bau aus dem Quelltext, was geprüft ist |

Die Bilder zeigen erfundene Beispieldaten.

## Schnelleinstieg

Dieser Abschnitt führt vom Installationsmedium zur ersten weitergeleiteten Nachricht. Er beschränkt sich auf das Nötige
und verweist jeweils auf die Einzelheiten.

### Das Prinzip

```mermaid
flowchart LR
    S["Absender<br>schickt eine Nachricht"] --> Q{"freigegeben<br>und gültig?"}
    Q -->|ja| Z["syslog-ng leitet sie<br>an die Ziele weiter"]
    Q -->|nein| L["verworfen, erscheint<br>im Live-Log"]
    L --> A["Administrator<br>gibt frei oder ignoriert"]
```

Fünf Begriffe genügen für den Anfang:

| Begriff | Bedeutung |
|---|---|
| **Host** | Ein freigegebener Absender, erkannt an seiner IP-Adresse. |
| **Gruppe** | Hosts mit gleichem Format und gleichen Grenzen, zum Beispiel „Linux-Server“. Jeder Host gehört genau einer Gruppe an. |
| **Profil** | Fertige Filterwerte für ein System, zum Beispiel „Fortinet FortiGate“. 10 Profile werden mitgeliefert. |
| **Empfänger** | Ein Port, an dem syslog-ng Nachrichten annimmt: UDP, TCP oder TLS. |
| **Ziel** | Ein System, das die angenommenen Nachrichten erhält, zum Beispiel ein SIEM. |

### 1. Appliance installieren

Rechner oder virtuelle Maschine vom Installationsmedium starten und dem Installer folgen. Er richtet gateOS und
syslogGate gemeinsam ein und fragt Rollen der Netzwerkkarten, Adressen, Administrator und die Netze der Absender ab.
**Der gewählte Datenträger wird vollständig gelöscht.** Einzelheiten stehen im
[Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#installation), der Weg ohne gateOS
unter [Installation auf OpenBSD](#installation-auf-openbsd).

### 2. Anmelden

Die Konsole zeigt nach dem Start die Adresse der Weboberfläche und den Fingerabdruck ihres Zertifikats. Diesen vor der
ersten Anmeldung mit der Anzeige im Browser vergleichen und dann mit dem Administratorkonto aus der Installation
anmelden. Die Startseite zeigt die Checkliste der Inbetriebnahme:

![Checkliste der Inbetriebnahme mit sieben Schritten](images/de/setup.webp)

### 3. Ziel und Empfänger einrichten

Unter **Einstellungen › Netzwerk › Ziele** das auswertende System eintragen, möglichst mit TLS. Unter **Empfang** einen
Empfänger anlegen: Port 5514 über UDP genügt für den Anfang, gateOS leitet den üblichen Port 514 dorthin um. Für TLS ist
zuerst das [Serverzertifikat](#zertifikate) nötig. Beides steht zunächst im Entwurf; mit „Prüfen und aktivieren“ wird es
[wirksam](#änderungen-prüfen-und-aktivieren).

![Ziele mit Endpunkt, Übertragung, Auswahl und Zählern der Zustellung](images/de/targets.webp)

### 4. Direkten Weg sperren

Auf der Firewall zwischen den Absendern und dem auswertenden System den direkten Syslog-Verkehr sperren. Ohne diese Regel
lässt sich syslogGate umgehen. Danach in der Checkliste bestätigen; syslogGate kann die Regel nicht selbst prüfen.

### 5. Gruppe anlegen und Absender umstellen

Unter **Gruppen** eine Gruppe anlegen und das passende [Profil](#profile) anwenden. Die Seite *Profile* nennt die
Einstellung, die am Absender nötig ist. Dann einen Absender auf die Adresse aus der Checkliste umstellen.

![Seite einer Gruppe mit Hosts, Format, Grenzen, Profil, Empfängern und Weiterleitung](images/de/group.webp)

### 6. Absender freigeben

Seine erste Nachricht wird verworfen und steht in der **Übersicht** unter „Offene Entscheidungen“. „Freigeben“ öffnet sie;
dort Alias, Gruppe und Gültigkeit wählen und übernehmen:

![Freigabeseite mit Nachricht, Gruppe und Gültigkeit](images/de/approve.webp)

Ab jetzt erscheinen seine Nachrichten im **Live-Log** als „angenommen“, mit dem Stand der Übertragung je Ziel. Absender,
die nicht hierher gehören, mit „Ignorieren“ aus der Liste nehmen. Viele gleichartige Absender lassen sich als
[Netz](#netze-freigeben) in einem Schritt freigeben.

### 7. Betrieb absichern

- **E-Mail:** unter Einstellungen › E-Mail die [tägliche Zusammenfassung](#tägliche-benachrichtigung) und „Störungen
  sofort melden“ einschalten.
- **Zertifikat:** das selbstsignierte Zertifikat der [Weboberfläche](#weboberfläche) durch eines aus der eigenen PKI
  ersetzen.
- **Sicherung:** unter gateOS die [externe Sicherung](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#jede-nacht-auf-ein-anderes-system-sichern)
  einschalten, sonst die nächtlichen [Sicherungen](#sicherung-und-wiederherstellung) regelmäßig auf ein anderes System
  kopieren.
- **Konten:** für jede Person ein eigenes Konto anlegen, zum Nachsehen genügt die Rolle „Betrachter“.
- **Dokumentation:** unter Einstellungen › Dokumentation das erste [PDF](#systemdokumentation-pdf) erstellen und
  ablegen.

### Im Alltag

| Wie oft | Aufgabe | Wo |
|---|---|---|
| Bei Bedarf | Unbekannte Quellen freigeben oder ignorieren, Protokollfehler klären | [Übersicht](#übersicht) |
| Bei Bedarf | Auffälligkeiten und verstummte Hosts untersuchen | [Auffälligkeiten](#auffälligkeiten) |
| Wöchentlich | Aktualisierungen prüfen und installieren | [Aktualisierung](#aktualisierung) |
| Regelmäßig | Freigaben nicht mehr benötigter Hosts widerrufen | [Hosts](#hosts) |
| Nach größeren Änderungen | Systemdokumentation neu erstellen | [Systemdokumentation](#systemdokumentation-pdf) |

**Wie geht es weiter?** [Bedienung](#bedienung) beschreibt jede Seite, [Hochverfügbarkeit](#hochverfügbarkeit) den Betrieb
mit zwei Knoten und [Fehlersuche](#fehlersuche) die häufigsten Störungen.

## Bedienung

Das Menü steht links und ist gegliedert: Übersicht und Live-Log, *Quellen* (Hosts, Netze, Gruppen, Profile), *Auswertung*
(Statistik, Audit-Log) und *System* (Einstellungen und, bei Bedarf, Inbetriebnahme). Zahlen im Menü nennen offene
Aufgaben. Unten wechselt „Darstellung“ zwischen „wie System“, hell und dunkel.

Hosts, Netze, Gruppen und Profile gelten, sobald sie gespeichert sind. Werte unter *Einstellungen* sammeln sich dagegen in
einem [Entwurf](#änderungen-prüfen-und-aktivieren).

Die Oberfläche ist auf BITV 2.0 und WCAG 2.1 AA ausgerichtet und vollständig mit der Tastatur bedienbar; Ergebnisse und
bekannte Einschränkungen nennt die [Erklärung zur Barrierefreiheit](../ACCESSIBILITY.md).

**Suche (Strg+K).** Das Suchfeld oben auf jeder Seite findet Seiten und Einstellungen und sucht einen Begriff auf Wunsch im
Live-Log oder in den Hosts. Begriffe müssen nicht genau der Bezeichnung entsprechen: „zert“ führt zu den Zertifikaten und
zur Weboberfläche.

![Suche mit Treffern zum Begriff „zert“](images/de/search.webp)

### Inbetriebnahme

Solange ein erforderlicher Schritt offen ist, zeigt die Startseite Administratoren statt der
Übersicht eine Checkliste: Ziel und Empfänger einrichten, Firewall einrichten, Absender
umstellen und freigeben. Benachrichtigung und Zertifikat der Weboberfläche sind empfohlen. Die
Regeln der Firewall kann syslogGate nicht prüfen; ein Administrator bestätigt sie, das
Audit-Log hält dies fest. Auch nach der Inbetriebnahme erscheint die Checkliste wieder, wenn
zum Beispiel kein Ziel mehr aktiv ist.

| Schritt | Erledigt, wenn |
|---|---|
| Ziel einrichten | mindestens ein Ziel aktiv ist |
| Empfänger einrichten | mindestens ein nutzbarer Empfänger aktiv ist |
| Firewall einrichten | ein Administrator die Umsetzung bestätigt hat |
| Absender auf syslogGate umstellen | die erste Nachricht eingegangen ist |
| Absender freigeben | mindestens ein Absender freigegeben ist |
| Tägliche Benachrichtigung (empfohlen) | die Benachrichtigung eingeschaltet ist |
| Zertifikat der Weboberfläche (empfohlen) | das Zertifikat gültig und nicht selbstsigniert ist |

„Zur Übersicht“ zeigt die Übersicht einmalig an. Solange ein Schritt offen ist, steht die Checkliste im Menü unter
„System“.

### Übersicht

![Übersicht mit Kopfzeile, Nachrichten des Tages, offenen Entscheidungen, Auffälligkeiten und Kacheln](images/de/overview.webp)

Die Startseite fasst den Zustand in einem Satz zusammen. Darunter stehen:

- die Nachrichten des laufenden Tages je Stunde im Vergleich zu den Vortagen; ein Klick öffnet
  die neuesten Abweisungen,
- die offenen Entscheidungen (unbekannte Quellen und Protokollfehler freigegebener Hosts) und
  die Auffälligkeiten,
- die aktiven Hosts, die ablaufenden Freigaben und die Hinweise zu System und Einstellungen,
  zum Beispiel fehlende Ziele oder ablaufende Zertifikate.

Das Seitenmenü zählt offene Entscheidungen und ablaufende Freigaben.

### Auffälligkeiten

![Übersicht mit aufgeklappten Indikatoren und dem betroffenen Host](images/de/anomalies.webp)

Jeder Indikator vergleicht einen Host mit seinem eigenen bisherigen Verhalten. Die Übersicht führt jeden auslösenden
Indikator aufklappbar mit den betroffenen Hosts auf:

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

![Einstellungen der sechs Indikatoren mit Schaltern und ausgenommenen Hosts](images/de/thresholds.webp)

### Live-Log

![Live-Log mit Ergebnis der Prüfung und Stand der Übertragung](images/de/log.webp)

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

![Reiter „Offen“ mit unbekannten Quellen und Protokollfehlern](images/de/log-open.webp)

Aus dem Live-Log sind folgende Entscheidungen möglich:

- eine unbekannte Quelle mit Alias, Gruppe oder Profil und Gültigkeit freigeben,
- eine unbekannte Quelle ignorieren; sie bleibt blockiert, gilt aber nicht mehr als offen,
- bei einem Formatfehler den Host auf „Toleranz“ stellen,
- bei einer zu großen Nachricht die Maximalgröße der Gruppe anheben,
- einen Protokollfehler als erledigt markieren, etwa nach einer Korrektur am Host; tritt
  derselbe Fehler dort erneut auf, erscheint er wieder als offen.

![Freigabeseite mit Nachricht, Gruppe und Gültigkeit](images/de/approve.webp)

Abgewiesene Nachrichten werden nur bis zu einer festen Rate aufgezeichnet
(`syslog_ng.rejected_rate` je freigegebenem Host, `syslog_ng.unknown_rate` für alle
unbekannten Quellen zusammen, jeweils 20 je Sekunde). Damit kann eine Flut abgewiesener
Nachrichten die Festplatte nicht füllen. Die Zahlen in Live-Log und Statistik sind in diesem
Fall niedriger als die tatsächliche Zahl.

### Hosts

![Liste der Hosts mit Gruppe, Format, Gültigkeit und Nachrichten der letzten 24 Stunden](images/de/hosts.webp)

*Quellen › Hosts* führt alle freigegebenen Absender auf, filterbar nach Gruppe, Format und Zustand. Verstummte Hosts und
ablaufende Freigaben sind gekennzeichnet. „Host hinzufügen“ gibt einen Absender schon vor seiner ersten Nachricht frei.

Die Seite eines Hosts zeigt die geltenden Filterwerte und die letzten Nachrichten. Dort lässt sich der Host umbenennen, in
eine andere Gruppe verschieben, seine Freigabe befristen oder widerrufen und ein abweichendes Format festlegen:

![Seite eines Hosts mit Gruppe, Freigabe, Filter und letzten Nachrichten](images/de/host.webp)

### Gruppen und Formate

![Liste der Gruppen mit Format, Grenzen und Empfängern](images/de/groups.webp)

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

Die Seite einer Gruppe zeigt ihre Hosts und legt Format, Grenzen, Profil und zulässige Empfänger fest. Unten stehen die
Ziele, die Nachrichten der Gruppe erhalten:

![Seite einer Gruppe mit Hosts, Format, Grenzen, Profil, Empfängern und Weiterleitung](images/de/group.webp)

### Netze freigeben

Unter *Quellen › Netze* gibt ein Administrator ein ganzes Netz (IPv4 /16 bis /31, IPv6 /48 bis /127) frei, auf Wunsch befristet. Das Netz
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

![Seite „Profile“ mit eigenen und mitgelieferten Profilen](images/de/profiles.webp)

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

![Empfänger mit Protokoll, Adresse und Port](images/de/listeners.webp)

- **UDP** ist weder verschlüsselt noch bestätigt, und die Absenderadresse ist fälschbar. Die
  Freigabe nach Adresse ist über UDP daher kein sicherer Nachweis der Herkunft. TLS mit
  Clientzertifikat ist vorzuziehen, wo der Absender es unterstützt.
- **TLS** nimmt Verbindungen ab TLS 1.2 an. Verlangt ein Empfänger ein Clientzertifikat,
  muss es von der CA stammen, die unter *Einstellungen › Sicherheit › CA der Absender* hinterlegt ist.

![Ziele mit Endpunkt, Übertragung, Auswahl und Zählern der Zustellung](images/de/targets.webp)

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
  tägliche E-Mail enthält das Ereignis, sofern es unter *Einstellungen › E-Mail*
  gewählt ist. Mit „Störungen sofort melden“ geht sie zusätzlich sofort hinaus, ebenso das Ende der Störung. Störungen, die beim
  Einschalten schon bestehen, zeigt nur die Übersicht. Auf gateOS
  gehören dazu auch volle Dateisysteme, angehaltene Dienste und ausgefallene Netzwerkkarten.

### Zertifikate

![Zertifikate für Empfang und Ziele mit Aussteller und Ablauf](images/de/certificates.webp)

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

### Statistik

![Statistik mit Kennzahlen, Verlauf und Zusammensetzung der Nachrichten](images/de/stats.webp)

*Auswertung › Statistik* (`/stats`) zeigt Statistiken für einen wählbaren Zeitraum: die
Schnellauswahl aus `stats.ranges`, einen freien Bereich in ganzen Tagen oder einen im
Verlauf vergrößerten Ausschnitt. Angezeigt werden:

- Kennzahlen als Band über dem Verlauf: Nachrichten, abgewiesen mit Anteil, von unbekannten
  Quellen, Protokollfehler und aktive Quellen
- der Verlauf als Diagramm: angenommene Nachrichten oberhalb, abgewiesene gespiegelt unterhalb
  der Zeitachse, jeweils mit eigener Skala, damit die meist wenigen Abweisungen sichtbar
  bleiben. Bis 72 Stunden je Stunde, darüber je Tag. Beim Überfahren einer Säule erscheinen
  Zeitraum und Werte.
- die Zusammensetzung als gleich lange, geteilte Balken mit Prozentangabe und Wert:
  Ergebnis der Prüfung, Severity und Gründe der Protokollfehler
  (jeweils die vier häufigsten, der Rest als „Sonstige“)
- Ranglisten als Tabellen mit Balken: Quellen mit den meisten Nachrichten und den
  meisten Abweisungen, Nachrichten je Empfänger und die häufigsten Facilities

**Vergrößern im Verlauf:**

- Das Mausrad über dem Diagramm vergrößert um die Mausposition, Ziehen verschiebt den
  Zeitraum, ein Doppelklick zeigt den Tag stundenweise. Das kleinste Fenster umfasst
  12 Stunden, das größte die Aufbewahrungsdauer.
- Tastatur: Diagramm fokussieren, Pfeiltasten verschieben, `+` und `-` vergrößern bzw.
  verkleinern. Die Schaltflächen `+` und `−` neben dem Diagramm wirken ebenso.
- Unter dem Diagramm zeigt eine Übersicht den gesamten Datenbestand als Tageswerte; der
  angezeigte Ausschnitt ist markiert, ein Klick springt an die Stelle.
- Nach kurzer Ruhe folgen Kennzahlen, Zusammensetzung und Ranglisten dem Ausschnitt. Die
  Adresse enthält den Ausschnitt stundengenau (`?from=2026-12-03T08:00&to=…`) und kann als
  Lesezeichen gespeichert werden.
- Die Zeitreihe lädt die Seite einmalig über `GET /stats/series` (stündliche Werte der
  gesamten Aufbewahrung, mit den UTC-Abständen der eingestellten Zeitzone). Ohne
  JavaScript zeigt die Seite den Verlauf ohne Vergrößerung.

Die Diagrammfarben sind auf Farbsehschwächen geprüft und haben eine helle und eine dunkle
Variante.

Grundlage sind stündliche Aggregate, die bei der
Log-Auswertung in derselben Transaktion wie die Log-Einträge geschrieben werden. Sie werden
unabhängig vom Live-Log nach `stats.retention_days` gelöscht (Standard 365 Tage). Die
Seite wird nicht laufend aktualisiert.

### Audit-Log

![Audit-Log mit Zeit, Benutzer, Adresse, Aktion und Details](images/de/audit.webp)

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

### Systemdokumentation (PDF)

syslogGate dokumentiert sich selbst: Statt ein Betriebshandbuch von Hand nachzuführen, erzeugen Sie
es aus dem tatsächlichen Zustand.

![Seite „Dokumentation“ mit Angaben des Betreibers und bereits erstellten Dokumenten](images/de/documentation.webp)

*Einstellungen › Dokumentation* (Gruppe Betrieb) erstellt ein einzelnes PDF, das das gesamte System zum Zeitpunkt
der Erstellung beschreibt. Die Funktion steht allen Rollen außer Freigabe und Betrachter zur Verfügung. Das
Dokument enthält sicherheitsrelevante Angaben zur Konfiguration. Es ist entsprechend zu
schützen.

| Deckblatt | Zuordnung zum IT-Grundschutz |
|---|---|
| ![Deckblatt des PDF mit System, Dokumentkennung und Angaben des Betreibers](images/de/pdf-cover.webp) | ![Seite des PDF mit Anforderungen, Beitrag des Systems und Aufgaben des Betreibers](images/de/pdf-grundschutz.webp) |

- **Deckblatt:** System, Softwareversion, Zeitpunkt, Benutzer, Dokumentkennung, Angaben des
  Betreibers und Vollständigkeit. Angaben, die nicht erhoben werden konnten, sind dort einzeln
  genannt.
- **Kapitel:** Systemübersicht, Netz, Zugriffsschutz, Benutzer und Berechtigungen, Dienste und
  Kryptografie, Produktfunktion, Protokollierung, Datensicherung, Patch- und
  Änderungsmanagement mit Auszug aus dem Audit-Log, Härtung.
- **Produktfunktion:** Aufgabe und Datenschutz, Gruppen mit ihren Filterregeln, freigegebene Hosts,
  Empfänger, Ziele und Zertifikate. Protokolldaten sind nicht enthalten.
- **Zuordnung zum IT-Grundschutz:** Beitrag des Systems und verbleibende Aufgaben des Betreibers
  je Anforderung (IT-Grundschutz-Kompendium, Edition 2023). Die Angaben sind ohne Gewähr und auf
  die individuellen Anforderungen der Institution zu prüfen.
- **Anhang:** Konfigurationsdateien im Wortlaut mit Eigentümer, Rechten und SHA-256-Prüfsumme.
  Kennwörter und andere Geheimnisse sind durch `********` ersetzt; für diese Dateien entfällt
  die Prüfsumme.

Organisatorische Angaben (Betreiber, verantwortliche Stelle, Standort, Einstufungsvermerk,
Schutzbedarf) werden auf derselben Seite *Dokumentation* gepflegt. Der
Einstufungsvermerk erscheint in der Fußzeile jeder Seite.

Ohne gateOS entfallen die Angaben zum Betriebssystem; das Deckblatt weist darauf hin.

syslogGate speichert die Dokumente nicht. Jede Erstellung wird im Audit-Log als
`documentation.create` mit Dokumentkennung und SHA-256-Prüfsumme erfasst und auf der Seite
aufgeführt; ein abgelegtes Dokument lässt sich damit auf Unverändertheit prüfen
(`sha256 system-documentation-*.pdf`).

### Einstellungen

![Übersicht der Einstellungen mit dem Zustand jedes Bereichs](images/de/settings.webp)

Die Übersicht zeigt je Bereich den aktuellen Zustand; ein Klick öffnet die Seite. Ein farbiger Rand kennzeichnet Bereiche,
die in Ordnung sind oder Aufmerksamkeit brauchen. Das Menü ist nach Aufgaben gegliedert:

| Gruppe | Seiten |
|---|---|
| Netzwerk | Schnittstellen und Rollen¹, Routing¹, Empfang, Ziele |
| Sicherheit | Zertifikate für Empfang und Ziele, Zugriffslisten¹, Weboberfläche |
| Benutzer | Webbenutzer (mit Mindestlänge der Kennwörter), Verzeichnisdienst, Systemkonten (SSH)¹ |
| Benachrichtigungen | E-Mail, Auffälligkeiten, Syslog¹ |
| Freigaben und Anzeige | Nachrichten, Freigaben, Darstellung |
| Betrieb | Status und Dienste¹, Aktualisierungen¹, Sicherung, NTP und Zeitzone¹, Überwachung (SNMP)¹, Aufbewahrung, Hochverfügbarkeit¹, Externe Sicherung¹, Wartung¹, Dokumentation, Expertenansicht |

¹ nur unter gateOS

Jeder Wert wird schon beim Speichern geprüft. Ein ungültiger Wert kommt nicht in den Entwurf; die Seite bleibt mit der
Eingabe stehen und nennt Feld und zulässigen Bereich. Erläuterungen öffnet das Informationssymbol neben der Bezeichnung.
Selten benötigte Werte stehen am Ende einer Seite unter *Erweitert*; die zugeklappte Zeile nennt, wie viele davon vom
Standard abweichen.

Gespeichert wird in `/etc/sysloggate/settings/settings.yaml`. Beim ersten Start legt syslogGate die Datei mit den Werten aus
`config.yaml` an. Danach gelten die Werte aus der Datei; dieselben Schlüssel in `config.yaml` (im Beispiel mit `[settings]`
gekennzeichnet) sind dann ohne Wirkung. Systemwerte wie Pfade zeigt die *Expertenansicht* nur an; sie stehen
ausschließlich in `config.yaml`, das syslogGate nie schreibt.

### Änderungen prüfen und aktivieren

„Speichern“ legt eine Einstellung zunächst in den Entwurf. Wirksam wird sie erst mit „Prüfen und
aktivieren“ auf der Seite *Änderungen*. So lassen sich zusammengehörige Werte sammeln und
gemeinsam in Kraft setzen:

![Seite „Änderungen“ mit einem Entwurf, altem und neuem Wert](images/de/changes.webp)

- **Vergleich:** Je Eintrag stehen der bisherige und der neue Wert, wer ihn gespeichert hat und
  wann. Einzelne Einträge oder der ganze Entwurf lassen sich verwerfen.
- **Reihenfolge:** zuerst Produkteinstellungen, dann Systemeinstellungen, danach alle
  Netzänderungen gemeinsam, zuletzt der Verwaltungszugang. Bei einem Fehler endet die
  Aktivierung, die übrigen Änderungen bleiben im Entwurf.
- **Kennwort:** Enthält der Entwurf Systemeinstellungen von gateOS, werden das eigene Kennwort und, mit zweitem
  Faktor, ein Code einmal abgefragt.
- **Auf Probe (gateOS):** Änderungen, die den Zugang zur Verwaltung abschneiden könnten, gelten
  zunächst 120 Sekunden. Ohne Bestätigung aus einer neuen Verbindung stellt gateOS den vorigen
  Stand wieder her. Die Seite zeigt die verbleibende Zeit.
- **Zurücknehmen (gateOS):** Die jeweils letzte Netzänderung lässt sich auf dieser Seite einmalig
  zurücknehmen, solange die Netzdateien seitdem unverändert sind.
- **„Ausgangsstand geändert“:** Die Einstellungsdatei wurde nach dem Speichern des Entwurfs
  geändert, etwa an der Konsole. Den Entwurf verwerfen und die Änderungen neu erfassen.

Benutzer, Freigaben, Hosts und Gruppen sind vom Entwurf ausgenommen und gelten sofort.

### Netz, Zugang und Dienste (gateOS)

Diese Seiten ändern das Betriebssystem über `gatectl`. Dieselben Werte lassen sich an der Konsole
setzen; die Technik dahinter beschreibt das
[Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md).

**Schnittstellen und Rollen.** Ordnet Verwaltung (MGMT), Absender (INT, „Clients“) und Ziele (EXT, „Internet“) den
Netzwerkkarten zu, mit Adresse und DNS-Servern je Rolle. Bei einem Paar steht die gemeinsame Adresse
unter der eigenen.

![Schnittstellen mit Adressen und Routing-Domains, darunter die Zuordnung der Rollen](images/de/network.webp)

**Zugriffslisten (ACL).** Legt fest, welche Netze SSH und Weboberfläche erreichen und welche Absender
die Empfänger. Der untere Teil zeigt, wohin die Dienste des Systems selbst Verbindungen aufbauen dürfen.

![Zugriffslisten für Verwaltung und Absender sowie der ausgehende Verkehr der Dienste](images/de/access.webp)

**Status und Dienste.** Zeigt Laufzeit, Last, Dienste, Speicher und Schnittstellen. Dienste lassen
sich einzeln neu starten, das System neu starten oder herunterfahren.

![Systemzustand, Dienste, Auslastung und Netzwerkschnittstellen](images/de/status.webp)

### Benutzer und Anmeldung

![Webbenutzer mit Rollen und zweitem Faktor](images/de/users.webp)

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

### Tägliche Benachrichtigung

![E-Mail-Einstellungen mit Empfängern, Uhrzeit und wählbaren Ereignissen](images/de/notifications.webp)

Unter Einstellungen › E-Mail kann eine tägliche Zusammenfassung per E-Mail
eingeschaltet werden.

- **Versand:** syslogGate übergibt die E-Mail ohne Anmeldung und ohne TLS an den lokalen
  Mailserver (`mail.smtp` in `config.yaml`, Standard `127.0.0.1:25`). Der smtpd von
  OpenBSD leitet sie weiter (siehe Installation). syslogGate verwaltet keine Zugangsdaten.
- **Empfänger:** eine oder mehrere Adressen, durch Kommas getrennt, ohne Anzeigenamen.
  Ohne Absenderangabe gilt `sysloggate@<Hostname>`.
- **Uhrzeit:** in der Zeitzone aus Einstellungen › Darstellung. Die Zusammenfassung umfasst
  den Zeitraum seit der letzten Zusammenfassung bis zu dieser Uhrzeit. War das System zu
  dieser Uhrzeit ausgeschaltet, wird der Versand beim nächsten Start nachgeholt. Geprüft
  wird im Abstand von `mail.check_interval` (Standard 5 Minuten); nach einem
  Versandfehler erfolgt beim nächsten Lauf ein erneuter Versuch.
- **Ereignisse** (einzeln wählbar):
  - neue Hosts (im Zeitraum freigegeben)
  - die sechs Anomalie-Indikatoren der Übersicht; sie werden nur gemeldet, wenn der
    Indikator unter Auffälligkeiten eingeschaltet ist, und beziehen sich auf die
    24 Stunden vor der Uhrzeit. Jeder Host erscheint je Indikator einmal pro
    Zusammenfassung; bestätigte, stummgeschaltete und ausgenommene Hosts werden nicht
    gemeldet.
  - Systemereignisse:
    - Ablauf eines TLS-Zertifikats
    - syslog-ng hat die Konfiguration abgelehnt oder nicht geladen
    - Zertifikats-Helfer antwortet nicht
    - ein Ziel erhält keine Nachrichten
    - nächtliche Sicherung fehlgeschlagen
    - unter gateOS: geänderte Ports oder Ziele nicht im Paketfilter, Aktualisierungen verfügbar, Störung des Systems,
      Syslog-Server nicht verbunden, Hochverfügbarkeit

  syslogGate speichert Systemereignisse bei ihrem Auftreten (Tabelle `system_events`).
  Wiederholungen innerhalb einer Stunde werden in einem Eintrag gezählt; die E-Mail nennt
  erstes und letztes Auftreten sowie die Anzahl. Den Ablauf der Zertifikate ermittelt eine
  stündliche Prüfung. Gelöscht
  werden sie mit der Aufbewahrungsfrist des Live-Logs.
- **Störungen sofort melden:** Mit diesem Schalter gehen Störungen aus der Gruppe System zusätzlich sofort per E-Mail
  hinaus, ebenso ihr Ende. Eine Störung gilt nach etwa drei Minuten als eingetreten und nach fünf Minuten ohne sie als
  behoben. Störungen, die beim Einschalten schon bestehen, zeigt nur die Übersicht. Auf gateOS gehören dazu auch volle Dateisysteme, angehaltene Dienste und ausgefallene Netzwerkkarten
  (Handbuch von gateOS, Abschnitt „Alarme“). Fällt das ganze System aus, meldet das nur eine Überwachung von außen.
- **Ohne Ereignisse** wird keine E-Mail versandt.
- **Text:** Betreff und Text sind vorbelegt und bearbeitbar. Platzhalter:

  | Platzhalter | Inhalt |
  |---|---|
  | `{hostname}` | Hostname dieses Systems |
  | `{product}` | Produktname |
  | `{date}` | Datum der Zusammenfassung |
  | `{period}` | Zeitraum |
  | `{count}`, `{count_hosts}`, `{count_anomalies}`, `{count_system}` | Anzahl gesamt bzw. je Ereignisart |
  | `{new_hosts}`, `{anomalies}`, `{system_events}` | Liste je Ereignisart, ohne Einträge „keine“ |
  | `{events}` | alle Listen mit Zwischenüberschriften; leere Listen entfallen |

  Unbekannte Platzhalter werden beim Speichern abgelehnt. Solange der Standardtext
  unverändert ist, folgt er der Standardsprache der Oberfläche; ein geänderter Text bleibt
  unverändert. Listen und Datumsangaben folgen stets der Standardsprache.
  „Standardtext wiederherstellen“ setzt Betreff und Text zurück.
- **Vorschau und Testmail** (unter *Erweitert*) verwenden die Angaben des Formulars, ohne sie zu speichern.
  Die Testmail enthält Beispieldaten und das Betreff-Präfix „[Test]“.
- **Protokollierung:** Versand, Testmail und der erste Fehler einer Fehlerserie werden im
  Audit-Log erfasst (Benutzer `system` bzw. der angemeldete Benutzer). Ein Versandfehler
  erscheint als Aufgabe in der Übersicht, bis eine Zusammenfassung zugestellt wurde.
- Beim Einschalten gilt die letzte Uhrzeit als erledigt; die erste E-Mail folgt zur
  nächsten Uhrzeit.

### Sicherung und Wiederherstellung

![Sicherung mit Uhrzeit, vorhandenen Dateien und Inhalt](images/de/backup.webp)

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

![Seite „Hochverfügbarkeit“ mit Rolle, Partner, gemeinsamen Adressen und Befehlen](images/de/pair.webp)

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

Auf dem Backup lassen sich Gruppen, Hosts, Empfänger, Ziele und gemeinsame Einstellungen nicht ändern; ein Hinweis auf jeder
Seite führt zum Master. Änderbar bleiben Einstellungen, die nur diesen Knoten betreffen, etwa Weboberfläche, eigene
Netzadressen, Sicherung und Aktualisierung. Nach einer Übernahme kann es bis zu einer Minute dauern, bis die Oberfläche die
neue Rolle zeigt und Änderungen zulässt; der Empfang ist davon nicht betroffen.

### Aktualisierung

![Aktualisierungen mit verfügbaren Systemkorrekturen und Paketen](images/de/updates.webp)

Unter gateOS: **Einstellungen › Aktualisierungen**. Release hochladen (Archiv und `SHA256.sig`)
oder bei eingeschaltetem Online-Abruf „Nach Aktualisierungen suchen“ und „Herunterladen und
prüfen“. Die Seite zeigt nach der
Signaturprüfung die Release Notes und installiert nach Eingabe des Kennworts. Startet syslogGate
mit der neuen Version nicht, wird die vorige automatisch wiederhergestellt; nach einem
erfolgreichen Update ist sie unter „Vorige Version wiederherstellen“ abrufbar. Ältere
Versionen werden abgewiesen. Auf derselben Seite werden Systemkorrekturen und Pakete von
OpenBSD installiert, ebenso Releases von gateOS. Dabei zuerst syslogGate aktualisieren, dann
gateOS.

Unter „Bezugsquellen“ stehen der OpenBSD-Spiegel, ein HTTP-Proxy für Aktualisierungen und der
Abstand der automatischen Suche (stündlich, täglich, wöchentlich, monatlich oder nur auf
Anforderung). Funde erscheinen auf der Übersicht und in der täglichen Benachrichtigung;
heruntergeladen und installiert wird nur auf Anforderung. „Verbindung prüfen“ testet beide
Quellen. Bricht der eingetragene Proxy TLS auf, schlägt der Abruf der Produktreleases fehl, weil
gateOS nur öffentlichen Zertifizierungsstellen vertraut; dann das Release hochladen.

Ohne gateOS aktualisiert das [Installationsskript](#installation-auf-openbsd).

### Überwachung mit SNMP

![SNMP-Einstellungen mit abfragenden Systemen, Benutzer und Verfahren](images/de/snmp.webp)

Unter gateOS schaltet *Einstellungen › Überwachung (SNMP)* den Dienst `snmpd` von OpenBSD
ein; ab Werk ist er aus. Überwachungssysteme lesen damit Last, Speicher, Datenträger,
Netzwerkkarten, Firewall-Zähler und die Clusterrolle, ändern können sie nichts.

1. *Abfragende Systeme* eintragen. Nur sie lässt die Firewall zu.
2. *SNMPv3-Benutzer* und zwei Kennwörter mit 12 bis 64 Zeichen vergeben. Dieselben Angaben
   im Überwachungssystem eintragen: Anmeldung mit SHA-256, Verschlüsselung mit AES-128.
3. *SNMP aktivieren* einschalten und den Entwurf aktivieren.
4. Bei Bedarf die MIB-Dateien herunterladen und im Überwachungssystem einspielen.

Angaben im Überwachungssystem, zum Beispiel in Checkmk:

| Feld im Überwachungssystem | Wert |
|---|---|
| Security Level | authPriv (mit Authentication und Privacy) |
| Security Name | *SNMPv3-Benutzer* |
| Authentication Protocol | wie *Verfahren für die Anmeldung*, ab Werk SHA-256 |
| Authentication Password | *Kennwort für die Anmeldung* |
| Privacy Protocol | AES-128, auch CFB-AES-128 oder AES genannt |
| Privacy Password | *Kennwort für die Verschlüsselung* |

Meldet das Überwachungssystem einen Fehler beim Entschlüsseln, stimmt das Privacy Protocol
oder das Kennwort für die Verschlüsselung nicht. DES, AES-192 und AES-256 funktionieren
nicht.

Für Systeme ohne SNMPv3 lässt sich unter *Erweitert* SNMPv2c zulassen. Community und Werte
werden dabei unverschlüsselt übertragen. Werte von syslogGate selbst, etwa die Zahl abgewiesener
Nachrichten, stehen über SNMP nicht zur Verfügung; Traps werden nicht gesendet.

## Systemanforderungen

| | Minimum | Empfehlung |
|---|---|---|
| Betriebssystem | gateOS oder OpenBSD 8.0, amd64 | gateOS |
| Arbeitsspeicher | 2 GB (erprobt) | 2 GB oder mehr |
| Datenträger | 11 GB | nach Größe der Puffer, siehe unten |
| Netzwerkkarten | 1 | 3: Verwaltung, Absender, Ziele |

Der Platzbedarf entsteht in `/var`:

- **Puffer der Ziele** (`/var/spool/sysloggate`): bis zur eingestellten Größe je Ziel. Diese Größe muss frei sein. Ein Ziel
  mit 4096 MiB Puffer braucht bei einem Ausfall also bis zu 4 GiB.
- **Journal** (`/var/log/sysloggate`): wird ab 100 MB rotiert, drei Archive bleiben erhalten.
- **Datenbank** (`/var/db/sysloggate`): wächst mit der Zahl der Nachrichten und der Aufbewahrung. Bei hohem Aufkommen unter
  *Einstellungen › Nachrichten* die Frist für angenommene Nachrichten verkürzen oder sie nicht speichern.
- **Sicherungen** (`/var/db/sysloggate-backups`): enthalten die Datenbank.

Messwerte zu Durchsatz und Dauerlast liegen noch nicht vor.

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

## Fehlersuche

Der schnellste Weg führt meist über das Live-Log: Kommt die Nachricht an, und wie wurde sie bewertet?

| Beobachtung | Ursache und Abhilfe |
|---|---|
| Der Absender erscheint nicht im Live-Log | Die Nachricht erreicht keinen Empfänger. Adresse, Port und Protokoll am Absender prüfen, dann unter Zugriffslisten (ACL), ob sein Netz zugelassen ist. |
| „unbekannte Quelle“ | Die Adresse ist nicht freigegeben. Der Eintrag lässt sich im Live-Log freigeben. |
| „Protokollfehler“ | Format, Priorität oder Größe passen nicht zur Gruppe; der Grund steht darunter. Den Absender nach der Seite [Profile](#profile) einstellen oder den Host auf „Toleranz“ stellen. |
| „falscher Empfänger“ | Die Gruppe lässt diesen Empfänger nicht zu, etwa UDP statt TLS. |
| „über Ratenlimit“ | Der Host sendet mehr als erlaubt. Ursache am Host klären oder das Ratenlimit der Gruppe anheben. |
| TLS-Verbindung kommt nicht zustande | Der Absender vertraut dem Serverzertifikat nicht, oder sein Clientzertifikat stammt nicht von der hinterlegten CA der Absender. |
| „wartet“ oder „Ziel erhält keine Nachrichten“ | Das Ziel ist nicht erreichbar oder lehnt ab. Adresse, Port, Zertifikat und Firewall vor dem Ziel prüfen. |
| „nicht weitergeleitet“ | Kein Ziel nimmt Nachrichten dieser Gruppe oder dieses Schweregrads an. Die Auswahl der [Ziele](#empfang-und-ziele) prüfen. |
| Ein Host gilt als verstummt | Er hat in der eingestellten Zeit nichts gesendet: abgeschaltet, umgestellt oder gestört. |
| Keine tägliche E-Mail | Ohne Ereignisse wird keine versandt. Sonst eine Testmail senden (unter *Erweitert*) und den Mailserver prüfen. |
| Freigaben lassen sich nicht ändern | Das System ist das Backup eines Paares. Der Hinweis auf der Seite führt zum Master. |
| Browser meldet ein geändertes Zertifikat | Nach dem Neuausstellen erwartet. Den Fingerabdruck an der Konsole vergleichen. |

Meldungen des Dienstes stehen in `/var/log/daemon` unter dem Namen `sysloggate`. Ob die Konfiguration gültig ist, prüfen als
root:

```sh
sysloggate -config /etc/sysloggate/config.yaml -check-config
/usr/local/sbin/syslog-ng --syntax-only -f /etc/syslog-ng/syslog-ng.conf
```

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

### Screenshots dieses Handbuchs

Die Bilder stammen aus einer Instanz mit erfundenen Beispieldaten (`internal/web/demo_test.go`), damit sie keine Angaben
aus echten Netzen enthalten. Nach Änderungen an der Oberfläche nimmt dieser Befehl alle oder einzelne Bilder neu auf;
nötig sind Go, Node.js und Chrome:

```sh
node docs/images/capture.mjs
node docs/images/capture.mjs overview log
```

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
