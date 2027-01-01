<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="syslogGate" width="420">
  </picture>
</h1>

<p align="center"><a href="README.md">Deutsch</a> | <strong>English</strong></p>

**syslogGate accepts log data only from approved systems, checks it and passes it on.** Servers, firewalls and network
devices send to syslogGate instead of directly to the SIEM or the log archive. Whatever is unknown or malformed is
rejected, shown and can be decided with a few clicks.

syslogGate was developed at [FROMIX](https://www.fromix.de) for public authorities, critical infrastructure and other
operators of separated networks. It runs as a ready appliance on [gateOS](https://github.com/fromix-de/gateos), which is
based on OpenBSD, entirely in your own network and under the MIT licence.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/en/overview-dark.webp">
  <img src="docs/images/en/overview.webp" alt="Overview of syslogGate: messages of the day, open decisions and anomalies">
</picture>

**[Quick start](docs/MANUAL.md#quick-start)** · **[Manual](docs/MANUAL.md)** ·
**[Documents for procurement and audits](#documents-for-procurement-and-audits)**

## The problem

A central log system has to accept data from many networks, including less protected ones. Often it is therefore open to
every sender: any system can feed in arbitrary messages, a faulty application can flood it, and nobody notices when a
server falls silent. syslogGate puts one point in between where every sender has to be approved, every message is checked,
and it remains traceable who approved what and when.

```mermaid
flowchart LR
    S["Servers, firewalls,<br>network devices"] --> G["syslogGate<br>approved senders and<br>valid messages only"]
    G --> Z["SIEM"]
    G --> A["Log archive"]
    S --> F["Firewall blocks<br>the direct path"]
```

## At a glance

### Control what is accepted

| | |
|---|---|
| **Closed until approved** | Messages of unknown senders are discarded and shown for a decision. The last valid configuration stays in force even when syslogGate itself is stopped. |
| **Strict format check** | RFC 5424, RFC 3164 or tolerant for each group, with a maximum size and a rate limit. Control characters are cleaned. |
| **10 ready-made profiles** | Filter values and setup notes for OpenBSD, Linux, Windows, Fortinet, Palo Alto Networks, Sophos, Cisco, HPE Aruba and LANCOM, plus profiles of your own. |
| **Approve from the live log** | Open an unknown source, choose group and validity, approve it or ignore it for good. |
| **Whole networks and temporary approvals** | Approve a network in one step, with exceptions. An approval ends by itself if you want it to. |
| **UDP, TCP and TLS** | TLS from 1.2, optionally only with a client certificate of your PKI. A group can be bound to certain listeners. |

### Forward

| | |
|---|---|
| **Several targets** | Each target gets all messages or only those of selected groups and from a severity on, for example the SIEM only warnings and the archive everything. |
| **Buffer on disk** | While a target is unreachable, messages wait up to the configured size and are delivered later. |
| **Disturbed targets stand out** | The overview and the e-mail name targets that get no messages. |
| **Uniform format** | Messages are forwarded in RFC 5424, each with the verified address of the sender. |

### Detect and prove

| | |
|---|---|
| **Anomaly detection** | Six indicators compare every host with its own behaviour: sudden rise, more protocol errors, new message class, unusual hour, listeners not permitted, silent hosts. |
| **Sensitive data redacted** | Recognised user names, passwords, tokens and account numbers are unreadable in the interface. Every disclosure is in the audit log. |
| **A system that documents itself** | One click creates a PDF with network, rules, filters, targets, users and configuration files, mapped to the IT-Grundschutz Compendium (edition 2023). |
| **Audit log** | Every change made in the interface with person, time and address, kept for 730 days, with filters and PDF export. |
| **Statistics** | Course, senders, listeners and reasons of rejections, with continuous zoom. |
| **Daily e-mail** | Unknown sources, anomalies and faults in one message, faults immediately if you want. |

### Operate reliably

With gateOS as the foundation you also get:

| | |
|---|---|
| **High availability** | Two nodes with shared addresses and a synchronised configuration. If one fails, the other takes over. |
| **Changes with a way back** | Settings are collected in a draft and checked before they apply. The system reverts risky changes to network and access after 120 seconds unless somebody confirms them. |
| **The packet filter follows by itself** | Only the ports of the active listeners are open, for the permitted networks, and the way to the configured targets. |
| **Signed updates** | syslogGate, gateOS, OpenBSD patches and packages on one page, only with a valid signature, also without internet access. |
| **Backup** | Automatic every night, optionally encrypted to another system, plus a full backup for replacement hardware. |
| **Network connection** | IPv6 in addition to IPv4 on every interface, LACP bundles and VLANs. |
| **Separated networks** | Management, senders and targets have network interfaces of their own and separate routing domains. |

### Made for your environment

| | |
|---|---|
| **No cloud required, no telemetry** | No vendor account, no externally loaded content, no usage data to FROMIX or third parties. |
| **No lock-in** | Forwarding uses the open standard RFC 5424. You choose and replace the analysing system freely. |
| **Open source** | MIT licence, with a software bill of materials (SBOM) for each version. OpenBSD and the logging service syslog-ng below it are open source as well. |
| **Separated duties** | Six roles from approval to auditing, optionally a second factor for each account and sign-in through Active Directory or LDAP. |
| **Least privilege** | Neither the service nor syslog-ng runs as root. The service sees only the files it needs (`pledge`, `unveil`). |
| **Accessible and bilingual** | Targets WCAG 2.1 AA and BITV 2.0, usable by keyboard, light and dark, German and English. |

## Insights

| Decide on an unknown source | Investigate anomalies |
|---|---|
| [![Approval page with message, group and validity](docs/images/en/approve.webp)](docs/images/en/approve.webp) | [![Overview with expanded anomalies](docs/images/en/anomalies.webp)](docs/images/en/anomalies.webp) |
| **Follow messages** | **Evaluate statistics** |
| [![Live log with the result of the check and the state of the transmission](docs/images/en/log.webp)](docs/images/en/log.webp) | [![Statistics with course and composition of the messages](docs/images/en/stats.webp)](docs/images/en/stats.webp) |

<details>
<summary>A page of the system documentation: mapping to IT-Grundschutz (German)</summary>

<img src="docs/images/en/pdf-grundschutz.webp" alt="Page of the PDF with requirement, contribution of the system and tasks of the operator" width="640">

</details>

All pictures show invented sample data. More of them in the [manual](docs/MANUAL.md#usage).

## First steps

1. Provide a computer or virtual machine with an amd64 processor, 2 GB of memory and a disk of at least 11 GB, preferably
   with three network cards.
2. Start from the installation medium. It sets up gateOS and syslogGate together, without internet access.
3. Sign in to the web interface. A checklist guides you through commissioning.

Step by step with pictures: **[Quick start](docs/MANUAL.md#quick-start)**. syslogGate can also be
[installed](docs/MANUAL.md#installation-on-openbsd) on an existing OpenBSD system; the functions of gateOS are then not
available.

## Scope and limits

- **syslogGate is neither an archive nor a SIEM.** By default it keeps accepted messages for 24 hours only. Retention and
  evaluation are the task of your targets.
- **It does not replace a firewall.** The firewall must block the direct path of the senders to the analysing system.
- **With UDP, the address of a sender can be forged.** Reliable proof of origin needs TLS with a client certificate.
- **Syslog has no acknowledgement.** When a connection breaks or a system fails, single messages can be missing; the
  manual names the cases.
- **The cluster has been tested with virtual machines**, not yet on dedicated hardware.

Controlled access to updates from isolated networks is the task of [patchGate](https://github.com/fromix-de/patchgate).

## Documents for procurement and audits

| Document | For whom | Content |
|---|---|---|
| [Manual](docs/MANUAL.md) | Administration | quick start, operation, installation, technology and security |
| [COMPLIANCE.md](COMPLIANCE.md) (German) | Information security officers | requirements of OPS.1.1.5, DER.1 and CON.3 mapped one by one, with text modules for the security concept |
| [DATENSCHUTZ.md](DATENSCHUTZ.md) (German) | Data protection officers | templates for the record of processing activities and the data protection impact assessment |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) (German) | Procurement, accessibility officers | manufacturer's statement on WCAG 2.1 AA and BITV 2.0 with test results and known limitations |
| [Manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md) | Administration | operating system, network, cluster, backup and updates |

> [!NOTE]
> These documents are self-assessments of the manufacturer, not certificates. syslogGate is
> neither certified by the BSI nor tested for accessibility by an external body. No product
> fulfils an IT-Grundschutz module on its own; the mapping states for every requirement which
> tasks remain with you.

## Support and contact

[www.fromix.de](https://www.fromix.de). Please report errors as an
[issue](https://github.com/fromix-de/sysloggate/issues), but vulnerabilities confidentially
through the contact on [www.fromix.de](https://www.fromix.de).

## Licence

[MIT](LICENSE). syslogGate is based on OpenBSD and is not affiliated with the OpenBSD project.
