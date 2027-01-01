<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="syslogGate" width="420">
  </picture>
</h1>

<p align="center"><a href="README.md">Deutsch</a> | <strong>English</strong></p>

syslogGate manages sender approvals, filters and destinations. The syslog-ng service receives, filters and forwards messages using the last configuration.

syslogGate runs as a ready appliance on [gateOS](https://github.com/fromix-de/gateos), which is based on OpenBSD, as a single system or as a pair of two nodes.

The [manual](docs/MANUAL.md) covers operation and security.

## Digital sovereignty

- **Open source:** syslogGate is available under the MIT licence. Its foundation is open source
  as well: the operating system OpenBSD and the logging service syslog-ng, installed from the
  OpenBSD packages.
- **No telemetry:** syslogGate sends no usage data, neither to FROMIX nor to third parties. It
  connects only to the targets, the DNS server and the local mail service you define.
- **No cloud required:** it runs entirely in your network, without a cloud service, a vendor
  account or externally loaded content.
- **No lock-in:** forwarding uses the open standard RFC 5424. You choose and replace the
  analysing system freely.

## Documents for procurement and audits

| Document | Content |
|---|---|
| [COMPLIANCE.md](COMPLIANCE.md) (German) | requirements of OPS.1.1.5, DER.1 and CON.3 mapped one by one |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) (German) | manufacturer's statement on WCAG 2.1 AA and BITV 2.0 with test results and known limitations |
| [DATENSCHUTZ.md](DATENSCHUTZ.md) (German) | templates for the record of processing activities and the data protection impact assessment |

> [!NOTE]
> These documents are self-assessments of the manufacturer, not certificates. syslogGate is
> neither certified by the BSI nor tested for accessibility by an external body.

Together with syslog-ng, syslogGate secures the path of the log data. It complements the central log archive, the SIEM
and the firewall; it does not replace them. Controlled access to updates from isolated networks
is the task of [patchGate](https://github.com/fromix-de/patchgate).

## Getting started

[Operation on gateOS](docs/MANUAL.md#operation-on-gateos) · [Installation on OpenBSD](docs/MANUAL.md#installation-on-openbsd) · [Test status](docs/MANUAL.md#test-status)

Configure a listener and a destination, open the firewall port, redirect senders and approve them.

## Support and contact

[www.fromix.de](https://www.fromix.de). Please report errors as an
[issue](https://github.com/fromix-de/sysloggate/issues), but vulnerabilities confidentially
through the contact on [www.fromix.de](https://www.fromix.de).

## License

[MIT](LICENSE)
