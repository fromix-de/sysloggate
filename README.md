<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="syslogGate" width="420">
  </picture>
</h1>

<p align="center"><strong>Deutsch</strong> | <a href="README.en.md">English</a></p>

Mit syslogGate verwalten Sie Absenderfreigaben, Filter und Ziele. syslog-ng empfängt, filtert und überträgt die Nachrichten mit der letzten Konfiguration.

syslogGate läuft als fertige Appliance auf [gateOS](https://github.com/fromix-de/gateos), das auf OpenBSD basiert, einzeln oder als Paar aus zwei Knoten.

Das [Handbuch](docs/HANDBUCH.md) beschreibt Betrieb und Sicherheit.

## Digitale Souveränität

- **Offener Quellcode:** syslogGate steht unter der MIT-Lizenz. Auch das Fundament ist quelloffen:
  das Betriebssystem OpenBSD und der Protokolldienst syslog-ng, installiert aus den
  Paketen von OpenBSD.
- **Keine Telemetrie:** syslogGate sendet keine Nutzungsdaten, weder an FROMIX noch an Dritte.
  Verbindungen entstehen nur zu den Zielen, dem DNS-Server und dem lokalen Mailversand, die Sie
  selbst festlegen.
- **Kein Cloud-Zwang:** Der Betrieb findet vollständig in Ihrem Netz statt, ohne Cloud-Dienst,
  ohne Benutzerkonto beim Hersteller und ohne extern geladene Inhalte.
- **Kein Anbieterzwang:** Die Weiterleitung nutzt den offenen Standard RFC 5424. Das
  auswertende System wählen und wechseln Sie frei.

## Unterlagen für Beschaffung und Prüfung

| Dokument | Für wen | Inhalt |
|---|---|---|
| [COMPLIANCE.md](COMPLIANCE.md) | Informationssicherheitsbeauftragte | Anforderungen aus OPS.1.1.5, DER.1 und CON.3 einzeln zugeordnet, mit Textbausteinen für das Sicherheitskonzept |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) | Beschaffung, Beauftragte für Barrierefreiheit | Herstellererklärung nach WCAG 2.1 AA und BITV 2.0 mit Testergebnissen und bekannten Einschränkungen |
| [DATENSCHUTZ.md](DATENSCHUTZ.md) | Datenschutzbeauftragte | Vorlagen für das Verzeichnis von Verarbeitungstätigkeiten und die Datenschutz-Folgenabschätzung |

> [!NOTE]
> Die Unterlagen sind Selbstauskünfte des Herstellers, keine Zertifikate. syslogGate ist weder
> vom BSI zertifiziert noch von einer externen Stelle auf Barrierefreiheit geprüft. Ein Produkt
> allein erfüllt keinen Grundschutz-Baustein; welche Aufgaben bei Ihnen bleiben, steht in der
> Zuordnung bei jeder Anforderung.

## Einordnung

syslogGate sichert mit syslog-ng den Weg der Protokolldaten. Es ersetzt weder das zentrale Protokollarchiv
noch ein SIEM oder eine Firewall, sondern ergänzt sie. Den kontrollierten Zugang zu Updates aus
abgeschotteten Netzen übernimmt der Baustein [patchGate](https://github.com/fromix-de/patchgate).

## Inbetriebnahme

[Betrieb auf gateOS](docs/HANDBUCH.md#betrieb-auf-gateos) · [Installation auf OpenBSD](docs/HANDBUCH.md#installation-auf-openbsd) · [Prüfstand](docs/HANDBUCH.md#prüfstand)

Empfang und Ziel einrichten, Port in der Firewall freigeben, Absender umstellen und die erkannten Systeme freigeben.

## Unterstützung und Kontakt

Einführung, Betrieb und Fragen zum Sicherheitskonzept: [www.fromix.de](https://www.fromix.de).
Fehler und Wünsche nehmen wir als
[Issue](https://github.com/fromix-de/sysloggate/issues) entgegen. Sicherheitslücken melden Sie
bitte nicht öffentlich, sondern über den Kontakt auf [www.fromix.de](https://www.fromix.de).

## Lizenz

[MIT](LICENSE)
