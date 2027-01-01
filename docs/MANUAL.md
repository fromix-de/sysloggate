# syslogGate: operation and technical manual

**English** | [Deutsch](HANDBUCH.md) · [Back to the overview](../README.en.md)

syslogGate is a configuration interface for the logging service **syslog-ng** on OpenBSD. It manages
approvals and filters, generates the configuration of syslog-ng from them and evaluates the
results. Receiving, filtering and forwarding is done by syslog-ng only.

**New here?** The [quick start](#quick-start) leads to the first forwarded message in seven steps. All other chapters are
meant for reference.

| Chapter | Content |
|---|---|
| **[Quick start](#quick-start)** | From the installation medium to the first forwarded message |
| **[Usage](#usage)** | Every page of the web interface |
| · Daily work | [Overview](#overview), [Anomalies](#anomalies), [Live log](#live-log), [Hosts](#hosts), [Groups](#groups-and-formats), [Networks](#approving-networks), [Profiles](#profiles) |
| · Evaluation | [Statistics](#statistics), [Audit log](#audit-log), [System documentation](#system-documentation-pdf) |
| · Setup | [Listeners and targets](#listeners-and-targets), [Certificates](#certificates), [Settings](#settings), [Activating changes](#reviewing-and-activating-changes), [Users](#users-and-signing-in), [Notification](#daily-notification), [Backup](#backup-and-restore) |
| **[Operation on gateOS](#operation-on-gateos)** | Packet filter, [High availability](#high-availability), [Update](#update), [SNMP](#monitoring-with-snmp) |
| **[System requirements](#system-requirements)**, **[Installation](#installation-on-openbsd)** | Sizing, installation without gateOS, firewall |
| **[Troubleshooting](#troubleshooting)** | Frequent observations and their causes |
| **[Architecture](#architecture)**, **[Security](#security)** | Structure, privileges, remaining risks |
| **[Build](#build)**, **[Test status](#test-status)** | Building from source, what has been tested |

The pictures show invented sample data.

## Quick start

This section leads from the installation medium to the first forwarded message. It is limited to what is necessary and
refers to the details in each step.

### The principle

```mermaid
flowchart LR
    S["Sender<br>sends a message"] --> Q{"approved<br>and valid?"}
    Q -->|yes| Z["syslog-ng forwards it<br>to the targets"]
    Q -->|no| L["discarded, appears<br>in the live log"]
    L --> A["Administrator<br>approves or ignores"]
```

Five terms are enough to begin with:

| Term | Meaning |
|---|---|
| **Host** | An approved sender, recognised by its IP address. |
| **Group** | Hosts with the same format and the same limits, for example "Linux servers". Every host belongs to exactly one group. |
| **Profile** | Ready-made filter values for a system, for example "Fortinet FortiGate". 10 profiles are included. |
| **Listener** | A port on which syslog-ng accepts messages: UDP, TCP or TLS. |
| **Target** | A system that receives the accepted messages, for example a SIEM. |

### 1. Install the appliance

Start the computer or virtual machine from the installation medium and follow the installer. It sets up gateOS and
syslogGate together and asks for the roles of the network cards, addresses, administrator and the networks of the senders.
**The selected disk is erased completely.** Details are in the
[manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md#installation), the way without gateOS under
[Installation on OpenBSD](#installation-on-openbsd).

### 2. Sign in

After the start the console shows the address of the web interface and the fingerprint of its certificate. Compare it with
the one shown by the browser before signing in for the first time, then sign in with the administrator account from the
installation. The start page shows the commissioning checklist:

![Commissioning checklist with seven steps](images/en/setup.webp)

### 3. Set up a target and a listener

Under **Settings › Network › Targets** enter the analysing system, with TLS if possible. Under **Listeners** create a
listener: port 5514 over UDP is enough to begin with, gateOS redirects the usual port 514 to it. TLS needs the
[server certificate](#certificates) first. Both stay in the draft until "Review and activate" puts them
[into force](#reviewing-and-activating-changes).

![Targets with endpoint, transmission, selection and counters of the delivery](images/en/targets.webp)

### 4. Block the direct path

On the firewall between the senders and the analysing system, block direct syslog traffic. Without this rule syslogGate can
be bypassed. Then confirm it in the checklist; syslogGate cannot check the rule itself.

### 5. Create a group and point a sender to syslogGate

Under **Groups**, create a group and apply the matching [profile](#profiles). The page *Profiles* names the setting needed
on the sender. Then point one sender to the address from the checklist.

![Page of a group with hosts, format, limits, profile, listeners and forwarding](images/en/group.webp)

### 6. Approve the sender

Its first message is discarded and listed on the **overview** under "Open decisions". "Approve" opens it; choose alias,
group and validity there and apply:

![Approval page with message, group and validity](images/en/approve.webp)

From now on its messages appear in the **live log** as "accepted", with the state of the transmission for each target. Take
senders that do not belong here off the list with "Ignore". Many senders of the same kind can be approved in one step as a
[network](#approving-networks).

### 7. Secure the operation

- **E-mail:** switch on the [daily summary](#daily-notification) and "Report faults at once" under Settings › E-mail.
- **Certificate:** replace the self-signed certificate of the [web interface](#web-interface) with one from your own PKI.
- **Backup:** with gateOS switch on the [backup on another system](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md#backing-up-to-another-system-every-night),
  otherwise copy the nightly [backups](#backup-and-restore) to another system regularly.
- **Accounts:** create an account for every person; the role "viewer" is sufficient for looking things up.
- **Documentation:** create the first [PDF](#system-documentation-pdf) under Settings › Documentation and file it.

### Everyday work

| How often | Task | Where |
|---|---|---|
| When needed | Approve or ignore unknown sources, clear up protocol errors | [Overview](#overview) |
| When needed | Investigate anomalies and silent hosts | [Anomalies](#anomalies) |
| Weekly | Check for updates and install them | [Update](#update) |
| Regularly | Revoke approvals of hosts no longer needed | [Hosts](#hosts) |
| After major changes | Create the system documentation again | [System documentation](#system-documentation-pdf) |

**What next?** [Usage](#usage) describes every page, [High availability](#high-availability) the operation with two nodes
and [Troubleshooting](#troubleshooting) the most frequent faults.

## Usage

The menu is on the left and divided into sections: overview and live log, *Sources* (hosts, networks, groups, profiles),
*Evaluation* (statistics, audit log) and *System* (settings and, if needed, commissioning). Numbers in the menu state open
tasks. At the bottom, "Appearance" switches between "as system", light and dark.

Hosts, networks, groups and profiles apply as soon as they are saved. Values under *Settings*, in contrast, are collected in
a [draft](#reviewing-and-activating-changes).

The interface targets BITV 2.0 and WCAG 2.1 AA and can be used entirely by keyboard; the
[accessibility statement](../ACCESSIBILITY.md) (German) names results and known limitations.

**Search (Ctrl+K).** The search field at the top of every page finds pages and settings and, if you want, looks for a term
in the live log or in the hosts. Terms need not match the name exactly: "cert" leads to the certificates and to the web
interface.

![Search with the hits for a term](images/en/search.webp)

### Commissioning

While a required step is open, the start page shows administrators a checklist instead of the
overview: set up a target and a listener, set up the firewall, point the senders to syslogGate
and approve them. The notification and the certificate of the web interface are recommended.
syslogGate cannot check the rules of the firewall; an administrator confirms them, and the audit
log records it. The checklist also returns after the commissioning, for example when no target
is enabled any more.

| Step | Done when |
|---|---|
| Set up a target | at least one target is active |
| Set up a listener | at least one usable listener is active |
| Set up the firewall | an administrator has confirmed the implementation |
| Point the senders to syslogGate | the first message has arrived |
| Approve senders | at least one sender is approved |
| Daily notification (recommended) | the notification is switched on |
| Certificate of the web interface (recommended) | the certificate is valid and not self-signed |

"To the overview" shows the overview once. While a step is open, the checklist is listed in the menu under "System".

### Overview

![Overview with header, messages of the day, open decisions, anomalies and tiles](images/en/overview.webp)

The start page sums up the state in one sentence. Below it are:

- the messages of the current day per hour compared to the previous days; a click opens the
  latest rejections,
- the open decisions (unknown sources and protocol errors of approved hosts) and the anomalies,
- the active hosts, the expiring approvals and the notes on the system and the settings, for
  example missing targets or expiring certificates.

The side menu counts open decisions and expiring approvals.

### Anomalies

![Overview with expanded indicators and the host concerned](images/en/anomalies.webp)

Every indicator compares a host with its own previous behaviour. The overview lists each triggered indicator, which opens
to show the hosts concerned:

| Indicator | Reports when | Default |
|---|---|---|
| Sudden rise | a host sends far more messages than on an average day before | factor 5, at least 1000, 7 days |
| Rise of protocol errors | a host sends far more invalid messages | factor 5, at least 20, 7 days |
| New message class | a host uses a combination of facility and severity for the first time | at least 5, 30 days |
| Unusual time of day | a host sends in an hour in which it never sends otherwise | at least 10, 30 days |
| Listeners not allowed | a host uses a listener its group may not use | at least 1 |
| Silent hosts | an approved host stops sending | 24 hours |

The values are found under *Settings › Indicators*. An anomaly can be acknowledged or muted;
after a false alarm the host is excluded from the indicator.

![Settings of the six indicators with switches and excluded hosts](images/en/thresholds.webp)

### Live log

![Live log with the result of the check and the state of the transmission](images/en/log.webp)

The live log has three tabs: *All*, *Open* and *Ignored*. Every message has one of these
verdicts:

| Verdict | Meaning |
|---|---|
| accepted | valid and forwarded to all active targets |
| unknown source | The address is not approved. |
| wrong listener | The group of the host may not use the listener. |
| protocol error | Priority, format or size do not match the rules of the group. The reason is shown below. |
| above rate limit | The host exceeded the rate limit of its group. The journal holds at most one such message per second and host. |

Accepted messages show their targets and the state of the transmission:

| State | Meaning |
|---|---|
| transmitted | syslog-ng sent the message to the target. |
| being transmitted | The message has just been received. |
| waiting | The target is unreachable or too slow; the message is in the buffer. |
| uncertain | Messages may have been lost in this period, because the buffer was full, the target was changed or, after a restart of syslog-ng, not all accepted messages are counted as sent or waiting. |
| state unknown | syslog-ng does not report its counters. |

syslog-ng counts per target, not per message. syslogGate reads the counters every 10 seconds
while messages are on their way and derives the state from them. This is no proof of
delivery: syslog has no confirmation of receipt, and with UDP it stays unknown whether a
message arrived. With TCP and TLS, too, the last messages can be missing after a connection
was interrupted.

syslogGate is no archive. Accepted messages are in the targets; the database keeps them for
24 hours by default (*Settings › Messages*: do not store, 1 hour, 24 hours, 7 days or as long
as rejected ones). Rejected messages exist only here and are kept for 30 days. Statistics and
anomalies are based on separate counters.

User names, passwords, tokens, e-mail addresses, card and account numbers are blackened in the
web interface as far as syslogGate recognizes them. Administrators can make them visible for
15 minutes, which is recorded in the audit log. The recognition relies on common notations and
does not find everything. Database, journal, backups and targets contain the unchanged texts.

![Tab "Open" with unknown sources and protocol errors](images/en/log-open.webp)

These decisions are possible in the live log:

- approve an unknown source with alias, group or profile, and validity,
- ignore an unknown source; it stays blocked but no longer counts as open,
- after a format error, switch the host to "tolerant",
- after a message that is too large, raise the maximum size of the group,
- mark a protocol error as settled, for example after a correction on the host; if the same
  error occurs there again, it reappears as open.

![Approval page with message, group and validity](images/en/approve.webp)

Rejected messages are recorded only up to a fixed rate (`syslog_ng.rejected_rate` per approved
host, `syslog_ng.unknown_rate` for all unknown sources together, 20 per second each). A flood
of rejected messages therefore cannot fill the disk. In that case the numbers in the live log
and the statistics are lower than the actual number.

### Hosts

![List of the hosts with group, format, validity and messages of the last 24 hours](images/en/hosts.webp)

*Sources › Hosts* lists all approved senders and can be filtered by group, format and state. Silent hosts and expiring
approvals are marked. "Add host" approves a sender before its first message.

The page of a host shows the filter values in force and the latest messages. There the host can be renamed or moved to
another group, its approval limited in time or revoked, and a different format set:

![Page of a host with group, approval, filter and latest messages](images/en/host.webp)

### Groups and formats

![List of the groups with format, limits and listeners](images/en/groups.webp)

A host belongs to exactly one group. The group defines the filter; a single host may use a
different format.

| Format | Accepted |
|---|---|
| RFC 5424 | only complete messages with a valid header and valid structured data |
| RFC 3164 | only messages with priority, timestamp and host name in the older BSD format |
| Tolerant | every message with a valid priority; missing header fields are completed |

Maximum size, rate limit and the removal of control characters apply to every format. Every
forwarded message carries the IP address it was received from in the structured data element
`origin`. The target can identify the sender by it even if the host name in the message
differs.

The page of a group shows its hosts and sets format, limits, profile and permitted listeners. The targets that receive
messages of the group are listed at the bottom:

![Page of a group with hosts, format, limits, profile, listeners and forwarding](images/en/group.webp)

### Approving networks

Under *Sources › Networks*, an administrator approves a whole network (IPv4 /16 to /31, IPv6 /48 to /127), for a limited time if required.
The network becomes a member of one or more groups; messages of all addresses in it are accepted like those of
approved hosts and processed with the settings of the group.

- **Precedence:** a decision about a single address takes precedence, even an approval that ended and “Ignore”. Of several
  networks the smallest one applies.
- **Exceptions:** an excluded address is not accepted through any other network either. It needs an approval of its own.
- **Traceability:** the page of the network shows who approved it and which addresses were active in the last 24 hours.
  Approval, changes and end are in the audit log.
- **Packet filter:** the approval does not open it. If gateOS does not allow the whole network, the page says so.
- **Caution with UDP:** the sender can be forged. Whoever pretends to have an address of the network can inject
  messages. Keep approved networks small and prefer TLS with client certificates.

### Profiles

![Page "Profiles" with own and built-in profiles](images/en/profiles.webp)

| Profile | Format | Maximum size | Rate limit per host |
|---|---|---|---|
| OpenBSD syslogd | RFC 3164 | 8 KiB | 500/s |
| Linux (rsyslog) | RFC 5424 | 8 KiB | 500/s |
| Linux/Unix (syslog-ng) | RFC 5424 | 8 KiB | 500/s |
| Windows Eventlog (NXLog) | RFC 5424 | 65,535 bytes | 500/s |
| Fortinet FortiGate | Tolerant | 16 KiB | 5000/s |
| Palo Alto Networks | RFC 3164 | 16 KiB | 5000/s |
| Sophos Firewall | Tolerant | 16 KiB | 5000/s |
| Cisco IOS | Tolerant | 8 KiB | 100/s |
| HPE Aruba Networking | Tolerant | 8 KiB | 100/s |
| LANCOM Systems | Tolerant | 8 KiB | 100/s |

Maximum sizes and rate limits are recommendations of syslogGate, not statements of the
vendors. Adapt them to your environment. The page *Profiles* names the setting each system
needs.

Own profiles can be created there, also as a copy of a built-in one. When a profile is
changed or deleted, existing groups keep their values.

### Listeners and targets

Both lists are under *Settings › Network* and can be changed only with the roles
administrator and rule management. Changes go to the
draft and take effect when it is activated.

![Listeners with protocol, address and port](images/en/listeners.webp)

- **UDP** is neither encrypted nor acknowledged, and the sender address can be forged. Over
  UDP, the approval by address is therefore no reliable proof of origin. Prefer TLS with a
  client certificate where the sender supports it.
- **TLS** accepts connections from TLS 1.2. If a listener requires a client certificate, it
  must be issued by the CA stored under *Settings › Security › CA of the senders*.

![Targets with endpoint, transmission, selection and counters of the delivery](images/en/targets.webp)

- **Targets over TLS** are checked against the certificates of the system
  (`/etc/ssl/cert.pem`) or the stored CA of your own. The name in the certificate must match
  the host entered.
- **Selection per target:** By default every target receives all accepted messages. A target can be limited to
  selected groups and to a lowest severity, for example a SIEM to “warning and above” and an archive to everything.
  The live log shows messages that match no target as “not forwarded”; they stay in the database only for the
  retention time. The page of a group names its targets.
- **Buffer:** If a target is unreachable, syslog-ng keeps the messages in memory and then on
  disk (`/var/spool/sysloggate`) up to the configured size. Messages beyond it are lost; the
  settings of the targets show delivered, waiting and lost messages. A crash of syslog-ng loses
  the messages in memory, a regular restart does not.
  If a target fails without closing the connection, for example by a power failure, messages count as
  delivered until the connection breaks. This can take some minutes; these messages are lost and are
  not counted. Where this is not acceptable, set up two targets.
- **Targets in trouble:** If messages wait for a target for more than five minutes, or messages
  may have been lost, the overview names the target and the beginning, also if messages are not
  stored. The daily e-mail contains
  the event if it is selected under *Settings › E-mail*. With “Report faults at once” it
  is also sent immediately, and so is the end of the fault. Faults that already
  exist when it is turned on are shown only in the overview. On gateOS this includes full file systems, stopped services
  and failed network cards.

### Certificates

![Certificates for listeners and targets with issuer and expiry](images/en/certificates.webp)

| Use | Task |
|---|---|
| Server certificate | identifies this system to the senders, required for TLS listeners |
| Client certificate | identifies this system to targets that require it |
| CA of the senders | checks the client certificates of the senders |
| CA of the targets | checks the server certificates of targets with a CA of their own |

The certificates are under *Settings › Security*. Actions there take effect at once and do not
go to the draft.

syslogGate creates the key and the CSR of the server and client certificate. Download the CSR,
have it signed by your PKI and upload the certificate. The helper checks that the certificate
matches the key before it installs it.

### Statistics

![Statistics with key figures, timeline and composition of the messages](images/en/stats.webp)

*Evaluation › Statistics* (`/stats`) shows statistics for a selectable period: the quick
selection from `stats.ranges`, a free range in whole days or a section zoomed in the
timeline. Displayed are:

- key figures as a band above the timeline: messages, rejected with share, from unknown
  sources, protocol errors and active sources
- the timeline as one chart: accepted messages above, rejected ones mirrored below the
  time axis, each with its own scale so that the usually few rejections remain
  visible. Hourly up to 72 hours, daily beyond. Hovering over a bar shows period and
  values.
- the composition as split bars of equal length with percentage and value:
  verdict, severity and reasons of the protocol errors (the
  four most frequent each, the rest as "Other")
- rankings as tables with bars: sources with the most messages and the most
  rejections, messages per listener and the most frequent facilities

**Zooming the timeline:**

- The mouse wheel over the chart zooms around the mouse position, dragging moves the
  period, a double click shows the day by hour. The smallest window is 12 hours, the
  largest the retention period.
- Keyboard: focus the chart, the arrow keys move, `+` and `-` zoom. The buttons `+` and
  `−` next to the chart zoom as well.
- Below the chart, an overview shows the entire data set as daily values; the displayed
  section is marked, a click jumps to the position.
- After a short pause, key figures, composition and rankings follow the section. The
  address contains the section to the hour (`?from=2026-12-03T08:00&to=…`) and can be
  saved as a bookmark.
- The page loads the time series once through `GET /stats/series` (hourly values of the
  entire retention period, with the UTC offsets of the configured time zone). Without
  JavaScript, the page shows the timeline without zoom.

The chart colours have been checked for colour vision deficiencies and have a light and a
dark variant.

The statistics are based on hourly aggregates, which
are written during log processing in the same transaction as the log entries. They are
deleted independently of the live log after `stats.retention_days` (default 365 days).
The page is not updated continuously.

### Audit log

![Audit log with time, user, address, action and details](images/en/audit.webp)

The audit log contains all changes made in the web interface and the actions of the system. It
can be filtered by period and user, and the selection can be exported as PDF (at most 10,000
entries). The export itself is recorded as `audit.export` with the filter and the SHA-256
checksum of the file.

Every entry is also written as a line `msg=audit` to the operational log (syslog, `daemon.info`).
If the system forwards its logs to a syslog server, an independent copy is kept there.

Entries are kept for 730 days by default (*Settings › Retention*, at least 90, 0 = unlimited).
The cleanup runs daily and is recorded as `audit.prune`, a change of the retention as
`audit.retention`. The newest entry of a change of the approvals is always kept, because the
system documentation states its date.

### System documentation (PDF)

syslogGate documents itself: instead of maintaining an operating manual by hand, you create it from the
actual state. The document is written in German.

![Page "Documentation" with the details of the operator and documents created so far](images/en/documentation.webp)

*Settings › Documentation* (group Operation) creates a single PDF that describes the whole system at the time of
creation. The function is available to all roles except approval and viewer. The document contains
security-relevant details of the configuration. Protect it accordingly.

| Cover | Mapping to IT-Grundschutz |
|---|---|
| ![Cover of the PDF with system, document ID and details of the operator](images/en/pdf-cover.webp) | ![Page of the PDF with requirements, contribution of the system and tasks of the operator](images/en/pdf-grundschutz.webp) |

- **Cover:** system, software version, time, user, document ID, details provided by the operator
  and completeness. Details that could not be collected are named individually.
- **Chapters:** system overview, network, access protection, users and permissions, services and
  cryptography, product function, logging, backup and recovery, patch and change management with
  an excerpt of the audit log, hardening.
- **Product function:** function and data protection, groups with their filter rules, approved hosts,
  listeners, targets and certificates. Log data is not included.
- **Assignment to IT-Grundschutz:** contribution of the system and remaining tasks of the
  operator per requirement (IT-Grundschutz-Kompendium, Edition 2023). The details are without
  guarantee and must be checked against the individual requirements of the institution.
- **Appendix:** configuration files verbatim with owner, permissions and SHA-256 checksum.
  Passwords and other secrets are replaced by `********`; these files have no checksum.

Organisational details (operator, responsible unit, location, classification marking,
protection need) are maintained on the same page *Documentation*. The classification
marking appears in the footer of every page.

Without gateOS, details of the operating system are omitted; the cover says so.

syslogGate does not store the documents. Every creation is recorded in the audit log as
`documentation.create` with the document ID and the SHA-256 checksum and listed on the page; a
filed document can thus be checked for changes (`sha256 system-documentation-*.pdf`).

### Settings

![Overview of the settings with the state of every area](images/en/settings.webp)

The overview shows the current state of every area; a click opens the page. A coloured edge marks areas that are in order
or need attention. The menu is arranged by task:

| Group | Pages |
|---|---|
| Network | Interfaces and roles¹, Routing¹, Listeners, Targets |
| Security | Certificates for listeners and targets, Access lists¹, Web interface |
| Users | Web users (with the minimum password length), Directory service, System accounts (SSH)¹ |
| Notifications | E-mail, Indicators, Syslog¹ |
| Approvals and display | Messages, Approvals, Display |
| Operation | Status and services¹, Updates¹, Backup, NTP and time zone¹, Monitoring (SNMP)¹, Retention, High availability¹, Backup on another system¹, Maintenance¹, Documentation, Expert view |

¹ on gateOS only

Every value is checked when it is saved. An invalid value does not enter the draft; the page keeps the input and names the
field and the allowed range. The information symbol next to a name opens its explanation. Rarely needed values stand at the
end of a page under *Advanced*; the folded line tells how many of them differ from their standard.

Settings are stored in `/etc/sysloggate/settings/settings.yaml`. On the first start syslogGate creates the file with the
values from `config.yaml`. Afterwards the values from the file apply; the same keys in `config.yaml` (marked `[settings]` in
the example) no longer have any effect. The *Expert view* only displays system values such as paths; they are found only in
`config.yaml`, which syslogGate never writes.

### Reviewing and activating changes

"Save" first puts a setting into the draft. It takes effect with "Review and activate" on the page
*Changes*. Values that belong together can thus be collected and put into force together:

![Page "Changes" with a draft, old and new value](images/en/changes.webp)

- **Comparison:** every entry shows the current and the new value, who saved it and when. Single
  entries or the whole draft can be discarded.
- **Order:** product settings first, then system settings, then all network changes together, and
  the access to the administration last. On an error the activation ends, the remaining changes stay
  in the draft.
- **Password:** if the draft contains system settings of gateOS, your own password is asked once.
- **On probation (gateOS):** changes that could cut off access to the administration apply for 120
  seconds first. Without a confirmation from a new connection, gateOS restores the previous state.
  The page shows the time left.
- **Taking back (gateOS):** the latest network change can be taken back once on this page, as long
  as the network files have not been changed since.
- **Draft out of date:** the settings file was changed after the draft had been saved, for example
  at the console. Discard the draft and enter the changes again.

Users, approvals, hosts and groups are not part of the draft and apply at once.

### Network, access and services (gateOS)

These pages change the operating system through `gatectl`. The same values can be set at the
console; the [manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md) describes the technology behind it.

**Interfaces and roles.** Assigns administration (MGMT), senders (INT, "clients") and targets (EXT, "internet") to the
network cards, with address and DNS servers per role. In a pair, the shared address is shown below
the node's own.

![Interfaces with addresses and routing domains, below them the assignment of the roles](images/en/network.webp)

**Access lists (ACL).** Sets which networks reach SSH and the web interface and which senders reach
the listeners. The lower part shows where the services of the system itself may connect to.

![Access lists for administration and senders, and the outgoing traffic of the services](images/en/access.webp)

**Status and services.** Shows uptime, load, services, storage and interfaces. Services can be
restarted one by one, the system can be restarted or shut down.

![State of the system, services, usage and network interfaces](images/en/status.webp)

### Users and signing in

![Web users with roles and second factor](images/en/users.webp)

**Roles.** An account has one or more fixed roles; their rights add up.

| Role | May |
|---|---|
| Administrator | everything |
| System management | change network, accounts, updates, the backup schedule and the other settings, but no rules and approvals, and neither create nor download backups. Can only give out the roles system management, audit and viewer |
| Rule management | change groups, profiles, listeners and targets, and everything “approval” may do |
| Approval | approve or ignore hosts and open requests |
| Audit | read everything including settings, audit log and system documentation, change nothing |
| Viewer | read overview, live log, hosts, groups and statistics |

In the shared draft everyone activates and discards only changes their roles allow. So that nobody can do everything alone, give
system management, rule management and audit to different persons and keep the administrator account for emergencies.

**Signing in.** The sign-in page opens a session. It ends with *Sign out*, after 15 minutes without activity and at the
latest after 8 hours (configurable under *Settings › Web interface*), also on a restart of the service and a change of
password or role. An open page that refreshes itself does not keep the session open. After five failed attempts for an
account from the same address the wait grows up to 5 minutes; an account is never locked for good. With IPv6 the /64
network counts as one address. Sign-ins, sign-outs and failed attempts are in the audit log. Scripts with basic auth are
not supported.

**Confirming the password.** Creating or deleting an account and changing its password or roles needs your own password.
An account created on the command line is recorded in the audit log as well.

**Second factor.** Off by default. Every user switches it on for their own account under *Account*: read the QR code with
an authenticator app (TOTP), enter a code and store the ten recovery codes safely. From then on signing in also needs a
code, and so does every change that asks for the password again. It can be switched off in the same place. The codes need
the correct time. They do not protect against a forged sign-in page that uses password and code at once. After the loss of
the device and the recovery codes another administrator resets the factor under *Users*, or root at the console, in a
cluster on the active node:

```sh
doas -u _sysloggate sysloggate -config /etc/sysloggate/config.yaml -reset-second-factor NAME
```

**Directory service.** Under *Settings › Directory service* users sign in with their account from Active Directory or
another LDAP directory, only over LDAPS with a checked certificate authority. One group each gives a role;
members of several groups get all their roles, without a group there is no access. No service account is needed. With the directory service set up, the sign-in page
offers the choice between *Local account* and *Directory service*; without it there is none. Local users stay valid,
even if the directory fails. A directory user with the name of a local user is refused. A lock or a change of groups in the directory takes effect at the next sign-in, at the latest
after the longest duration of the session. Users from the directory get no system account. Test the sign-in with *Check*
after the activation; the packet filter of gateOS needs some seconds for it. In a cluster the first sign-in of a directory
user is possible on the active node only.

### Daily notification

![E-mail settings with recipients, time and selectable events](images/en/notifications.webp)

Under Settings › E-mail a daily summary by e-mail can be enabled.

- **Delivery:** syslogGate hands the e-mail to the local mail server without
  authentication and without TLS (`mail.smtp` in `config.yaml`, default `127.0.0.1:25`).
  OpenBSD's smtpd forwards it (see installation). syslogGate does not manage any
  credentials.
- **Recipients:** one or more addresses, separated by commas, without display names.
  Without a sender, `sysloggate@<hostname>` is used.
- **Time:** in the time zone from Settings › Display. The summary covers the period since
  the previous summary up to this time. If the system was switched off at this time, the
  summary is sent at the next start. The check runs every `mail.check_interval` (default
  5 minutes); after a delivery error, the next run tries again.
- **Events** (selectable individually):
  - new hosts (approved within the period)
  - the six anomaly indicators of the overview; they are reported only if the indicator is
    enabled under Indicators, and refer to the 24 hours before the configured time. Each
    host appears once per indicator and summary; acknowledged, muted and excluded hosts
    are not reported.
  - system events:
    - TLS certificate expiring
    - syslog-ng rejected or did not load the configuration
    - certificate helper does not respond
    - a target gets no messages
    - nightly backup failed
    - on gateOS: changed ports or targets not in the packet filter, updates available, system fault, syslog server not
      connected, high availability

  syslogGate stores system events when they occur (table `system_events`). Repetitions
  within one hour are counted in one entry; the e-mail states the first and last
  occurrence and the count. An hourly check determines the expiry of the
  certificates. They are deleted with the retention period of
  the live log.
- **Report faults at once:** with this switch, faults of the group System are also sent by e-mail at once, and so is
  their end. A fault counts as begun after about three minutes and as over after five minutes without it. Faults that already exist
  when the switch is turned on are shown only in the overview. On gateOS this
  includes full file systems, stopped services and failed network cards (gateOS manual, section “Alarms”). If the whole
  system fails, only monitoring from outside reports it.
- **Without events** no e-mail is sent.
- **Text:** subject and text are prefilled and editable. Placeholders:

  | Placeholder | Content |
  |---|---|
  | `{hostname}` | Host name of this system |
  | `{product}` | Product name |
  | `{date}` | Date of the summary |
  | `{period}` | Period |
  | `{count}`, `{count_hosts}`, `{count_anomalies}`, `{count_system}` | Total count or count per event type |
  | `{new_hosts}`, `{anomalies}`, `{system_events}` | List per event type, "none" if empty |
  | `{events}` | All lists with subheadings; empty lists are omitted |

  Unknown placeholders are rejected when saving. As long as the default text is
  unchanged, it follows the default language of the user interface; a modified text stays
  as it is. Lists and dates always follow the default language. "Restore default text"
  resets subject and text.
- **Preview and test e-mail** (under *Advanced*) use the values of the form without saving them. The test
  e-mail contains sample data and the subject prefix "[Test]".
- **Logging:** delivery, test e-mail and the first error of a series of errors are
  recorded in the audit log (user `system` or the signed-in user). A delivery error appears
  as a task in the overview until a summary has been delivered.
- When the notification is enabled, the most recent configured time counts as done; the
  first e-mail follows at the next configured time.

### Backup and restore

![Backup with time, existing files and content](images/en/backup.webp)

A backup is a `tar.gz` archive with the database, `config.yaml`, `settings.yaml` and
`MANIFEST.txt`. *Settings › Backup* offers it for download; syslogGate also creates one every
night in `/var/db/sysloggate-backups`. It is stored on the same system and should be copied to
another system regularly.

The private keys of the TLS certificates are not included because the service cannot read
them. They are stored in `/etc/syslog-ng/sysloggate-tls` and need a backup of their own.

Restore on the system, as root:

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

At its start syslogGate writes the syslog-ng configuration from the database again.

## Operation on gateOS

The installation medium sets up gateOS and syslogGate together. The installer asks for the
roles of the network cards, the addresses, the administrator account and the networks of the
senders; see the
[manual of gateOS](https://github.com/fromix-de/gateos/blob/main/docs/MANUAL.md).

- **Reception:** A listener with the address `0.0.0.0` serves the internal network card. For
  senders with IPv6, add a second listener with the address `::`. The
  packet filter admits the ports of the active listeners only for the permitted networks and
  follows every change in the web interface. Port 514 (UDP and TCP) is always redirected to
  port 5514; for devices that only send to 514, a listener on port 5514 is enough.
- **Forwarding:** Outbound, syslog-ng may only reach the addresses and ports of the active
  targets. If the packet filter does not take over a change, the overview says so. syslog-ng
  reaches a target given by host name at its IPv4 address; for a target that only speaks
  IPv6, enter the IPv6 address.
- **System:** Network, access lists, system accounts, backup and updates are available under
  *Settings* in the web interface and at the console with `gatectl`.

### High availability

![Page "High availability" with role, partner, shared addresses and commands](images/en/pair.webp)

Two nodes form a pair with shared addresses. The manual of gateOS describes the pairing.
Synchronised are groups, hosts, profiles, listeners, targets, settings, accounts of the web
interface, ignored sources, and the certificates and keys of the TLS connections. For this,
listeners must use the address `0.0.0.0` or `::`, so that they are valid on both nodes.

The live log, statistics, audit log and the buffers of the targets are not synchronised:

- If a node fails, the other one takes over the shared address. Messages in the buffer of the
  failed node stay there and are sent only after its return.
- Messages sent over UDP during the takeover are lost. With TCP and TLS the senders connect
  again; messages can be missing there, too.
- Each node shows only the messages it received itself.

On the backup, groups, hosts, listeners, targets and common settings cannot be changed; a notice on every page leads to the
master. Settings that concern this node only stay available, such as the web interface, its own network addresses, backup
and updates. After a takeover it can take up to a minute until the interface shows the new role and permits changes;
reception is not affected.

### Update

![Updates with available system patches and packages](images/en/updates.webp)

On gateOS: **Settings › Updates**. Upload the release (archive and `SHA256.sig`) or, with
online retrieval switched on, use "Search for updates" and
"Download and check". After the signature check the page
shows the release notes and installs after the password is entered. If syslogGate does not
start with the new version, the previous one is restored automatically; after a successful
update it remains available under "Restore the previous version". Older versions are refused.
The same page installs OpenBSD binary patches and packages as well as releases of gateOS.
Update syslogGate first, then gateOS.

"Update sources" holds the OpenBSD mirror, an HTTP proxy for updates and the interval of the
automatic search (hourly, daily, weekly, monthly or on request only). Findings appear on the
overview and in the daily notification; nothing is downloaded or installed without a request.
"Test connection" tests both sources. If the proxy intercepts TLS, fetching product releases
fails because gateOS trusts public certificate authorities only; upload the release instead.

Without gateOS, the [installation script](#installation-on-openbsd) updates syslogGate.

### Monitoring with SNMP

![SNMP settings with querying systems, user and methods](images/en/snmp.webp)

On gateOS, *Settings › Monitoring (SNMP)* switches on the service `snmpd` of OpenBSD; it is
off by default. Monitoring systems read load, memory, disks, network cards, firewall counters
and the cluster role with it; they cannot change anything.

1. Enter the *Querying systems*. The firewall admits only these.
2. Set the *SNMPv3 user* and two passwords of 12 to 64 characters. Enter the same values in
   the monitoring system: authentication with SHA-256, encryption with AES-128.
3. Switch on *Enable SNMP* and activate the draft.
4. If needed, download the MIB files and import them into the monitoring system.

Values in the monitoring system, for example in Checkmk:

| Field in the monitoring system | Value |
|---|---|
| Security level | authPriv (with authentication and privacy) |
| Security name | *SNMPv3 user* |
| Authentication protocol | same as *Authentication method*, SHA-256 by default |
| Authentication password | *Authentication password* |
| Privacy protocol | AES-128, also called CFB-AES-128 or AES |
| Privacy password | *Encryption password* |

If the monitoring system reports a decryption error, the privacy protocol or the encryption
password does not match. DES, AES-192 and AES-256 do not work.

For systems without SNMPv3, SNMPv2c can be allowed under *Advanced*. Community and values are
then sent unencrypted. Values of syslogGate itself, such as the number of rejected messages, are
not available through SNMP; traps are not sent.

## System requirements

| | Minimum | Recommended |
|---|---|---|
| Operating system | gateOS or OpenBSD 8.0, amd64 | gateOS |
| Memory | 2 GB (tested) | 2 GB or more |
| Disk | 11 GB | according to the size of the buffers, see below |
| Network cards | 1 | 3: administration, senders, targets |

The space is needed in `/var`:

- **Buffers of the targets** (`/var/spool/sysloggate`): up to the configured size for each target. This size has to be free.
  A target with a buffer of 4096 MiB thus needs up to 4 GiB during an outage.
- **Journal** (`/var/log/sysloggate`): rotated from 100 MB on, three archives are kept.
- **Database** (`/var/db/sysloggate`): grows with the number of messages and the retention. With a high volume, shorten the
  period for accepted messages under *Settings › Messages* or do not store them.
- **Backups** (`/var/db/sysloggate-backups`): contain the database.

There are no measurements of throughput and continuous load yet.

## Installation on OpenBSD

These instructions apply to a dedicated physical or virtual host. Building from source: [Build](#build).

Internet access is required during installation.

```sh
base=https://github.com/fromix-de/sysloggate/releases/latest/download
ftp -o install.sh $base/install.sh
ftp -o SHA256.sig $base/SHA256.sig
signify -C -p /etc/signify/fromix-sysloggate-1.pub -x SHA256.sig install.sh
less install.sh
doas ksh install.sh
```

OpenBSD 8.0 on amd64 is supported. On other versions the script stops with a message;
`doas env FORCE=yes ksh install.sh` installs anyway. An update uses the same commands as the
installation; settings, database and certificates are kept.

### Steps of the script

- It checks the system, architecture and OpenBSD version and downloads the current release
  unless it was started from an unpacked release bundle. It verifies the
  signify signature (`SHA256.sig`) with `/etc/signify/fromix-sysloggate-1.pub` and stops without
  the key or with an invalid signature. Install the key once and compare its fingerprint with
  FROMIX through a second channel.
- It installs the package `syslog-ng` if it is missing.
- For an update it stops the service and saves the previous state to
  `/var/backups/sysloggate`. This archive contains the private TLS keys and is readable only
  by root.
- It ends an update before any change if an active listener has a port below 1024 (see
  [Firewall](#firewall)).
- It creates the accounts `_sysloggate` (service and web interface) and `_syslogng` (syslog-ng)
  and the directories:

  | Path | Owner, mode | Content |
  |---|---|---|
  | `/etc/sysloggate` | root, 0750 | `config.yaml`; the settings in `settings/` |
  | `/var/db/sysloggate` | `_sysloggate`, 0750 | database, certificate of the web interface |
  | `/etc/syslog-ng/conf.d` | `_sysloggate`, 0755 | generated configuration |
  | `/etc/syslog-ng/sysloggate` | `_sysloggate`, 0755 | address lists of the groups |
  | `/etc/syslog-ng/sysloggate-tls` | root:_syslogng, 0750 | keys and certificates, read-only for syslog-ng |
  | `/var/log/sysloggate` | root:_sysloggate, 0751 | journal; the file belongs to `_syslogng` |
  | `/var/spool/sysloggate` | `_syslogng`, 0700 | buffers of the targets |
  | `/var/db/sysloggate-ng` | `_syslogng`, 0700 | state and control socket of syslog-ng |

- For a new installation it asks for the address and port of the web interface, what to do
  with an existing `syslog-ng.conf`, and the administrator account.
- It adds exactly these rules to `/etc/doas.conf` and checks the file with `doas -C`:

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

- It replaces `syslog-ng.conf` with the template `syslog-ng.conf.example` (backup
  `syslog-ng.conf.bak`) or keeps the existing file. The file then needs the line
  `@include "/etc/syslog-ng/conf.d/sysloggate.conf"`.
- It extends `/etc/newsyslog.conf`: the journal is rotated at 100 MB, three archives are kept.
- It disables the service `syslog_ng` of the package, which starts syslog-ng as root, and
  replaces it with `sysloggate_ng` under the account `_syslogng`.
- It enables and starts `sysloggate_ng` and `sysloggate` and prints the SHA-256 fingerprint of the
  certificate of the web interface for comparison in the browser.

Without a terminal the defaults apply, or the variables `WEB_ADDRESS`, `WEB_PORT`,
`SYSLOG_CONF_ACTION` (`replace` or `keep`) and `ADMIN_USER`, passed with
`doas env NAME=value ksh install.sh`. The administrator account is then created on the command
line:

```sh
su -s /usr/local/bin/sysloggate _sysloggate -config /etc/sysloggate/config.yaml -create-user admin -role admin
```

### Relation to syslogd of the base system

The local logs of the system stay with OpenBSD's syslogd. The syslog-ng template therefore
reads neither `/dev/log` nor the source `openbsd()`. Both services run side by side.

syslogd occupies UDP port 514 as soon as `/etc/syslog.conf` contains a destination over UDP.
The listeners of syslogGate only use ports of at least 1024 and are not affected.

### Firewall

`install.sh` does not change `pf.conf`. Allow the ports of the listeners for the networks of
the senders, and the web interface only for the management network. Example:

```
pass in on egress proto tcp from 192.0.2.0/24 to port 6514
pass in on egress proto tcp from 198.51.100.0/24 to port 8443
```

syslog-ng runs without root privileges and cannot open ports below 1024. For devices that
always send to port 514, PF redirects the connections to the port of the listener. The address
of the sender is preserved. Example for a listener on 192.0.2.10, port 5514:

```
pass in on egress proto udp from 192.0.2.0/24 to 192.0.2.10 port 514 rdr-to 192.0.2.10 port 5514
pass in on egress proto tcp from 192.0.2.0/24 to 192.0.2.10 port 514 rdr-to 192.0.2.10 port 5514
```

The protocol break is only effective if the senders cannot reach the evaluating system
directly as well. Ensure this in the firewall between the two networks.

### Web interface

syslogGate serves the web interface over HTTPS and creates a self-signed certificate at its
first start. *Settings › Web interface* shows it and replaces it with a certificate of your
own PKI; address and port are changed there as well. If relayd is to terminate TLS, see
`deploy/relayd.conf.example`.

The daily e-mail needs OpenBSD's smtpd. syslogGate hands e-mails to `127.0.0.1:25` without
authentication (`mail.smtp`).

## Troubleshooting

The live log is usually the fastest way: does the message arrive, and what was the verdict?

| Observation | Cause and remedy |
|---|---|
| The sender does not appear in the live log | The message reaches no listener. Check address, port and protocol on the sender, then under Access lists (ACL) whether its network is permitted. |
| "unknown source" | The address is not approved. The entry can be approved in the live log. |
| "protocol error" | Format, priority or size do not match the group; the reason is shown below. Set up the sender as described on the page [Profiles](#profiles) or switch the host to "tolerant". |
| "wrong listener" | The group does not permit this listener, for example UDP instead of TLS. |
| "above rate limit" | The host sends more than permitted. Find the cause on the host or raise the rate limit of the group. |
| No TLS connection | The sender does not trust the server certificate, or its client certificate was not issued by the stored CA of the senders. |
| "waiting" or a target that gets no messages | The target is unreachable or refuses. Check address, port, certificate and the firewall in front of the target. |
| "not forwarded" | No target takes messages of this group or severity. Check the selection of the [targets](#listeners-and-targets). |
| A host counts as silent | It sent nothing within the configured time: switched off, reconfigured or faulty. |
| No daily e-mail | Without events none is sent. Otherwise send a test e-mail (under *Advanced*) and check the mail server. |
| Approvals cannot be changed | The system is the backup of a pair. The notice on the page leads to the master. |
| The browser reports a changed certificate | Expected after a renewal. Compare the fingerprint at the console. |

Messages of the service are in `/var/log/daemon` under the name `sysloggate`. Check as root whether the configuration is
valid:

```sh
sysloggate -config /etc/sysloggate/config.yaml -check-config
/usr/local/sbin/syslog-ng --syntax-only -f /etc/syslog-ng/syslog-ng.conf
```

## Architecture

```
Senders ──► syslog-ng ──► targets (RFC 5424, buffer)
               │
               └► journal ──► logtail ──► ingest ──► SQLite ◄── web (UI, SSE /events)
                                                                 │
                                                                 ▼
                                                           policy.Applier (transaction)
                                                                 │
                         syslogconf: render ► write atomically ►
                         doas syslog-ng --syntax-only ─(error)► roll back files + DB
                                                      └(OK)► doas syslog-ng-ctl reload
```

syslog-ng receives, filters and forwards. syslogGate is not in the path of the messages: when
the service `sysloggate` is stopped, syslog-ng continues with the last configuration.

The **journal** (`/var/log/sysloggate/events.log`) holds one line per message with the verdict
and the first 2048 bytes of the text. syslogGate reads it for the live log, the statistics
and the anomaly detection. It does not replace an archive; that is the task of the target.

| Package | Task |
|---|---|
| `cmd/sysloggate` | CLI, wiring, life cycle, permissions of the service |
| `internal/config`, `internal/settings` | values of syslogGate in `config.yaml` and in the settings |
| `internal/store` | tables, queries and migrations |
| `internal/syslogconf` | generate, check and load the syslog-ng configuration |
| `internal/policy` | activate a change only if syslog-ng accepts it |
| `internal/journal`, `internal/ingest` | evaluate and store the journal, feed the live log |
| `internal/tlscert` | certificates of listeners and targets, helper with root privileges |
| `internal/profiles` | filter values for common systems |
| `internal/anomaly`, `internal/notify` | indicators and events of the notification |
| `internal/redact` | Blackening of sensitive data for display |
| `internal/jobs` | retention, expiring approvals, certificate check |
| `internal/delivery` | state of the transfer and targets in trouble |
| `internal/report` | chapter of the system documentation, mapping to IT-Grundschutz |
| `internal/shared` | common state of a pair on gateOS |
| `internal/web`, `internal/locales` | pages, colours, logo and texts |

The shared library `github.com/fromix-de/libgate` is a separate Go module.

## Security

- **Input:** Every value that enters the syslog-ng configuration is checked against strict
  patterns when it is saved and when the file is generated. Message texts never enter the
  configuration. They are encoded in the journal and escaped in the interface.
- **Keys:** The service has no direct access to the private keys. A helper with root privileges,
  fixed arguments and limited input creates and installs them.
- **Web:** HTTPS from TLS 1.2, a strict content security policy without inline code. syslogGate serves all
  resources itself.
  - Sign-in page with a session in the cookie `__Host-session` (`Secure`, `HttpOnly`, `SameSite=Strict`); the server stores
    only the hash of its ID. Passwords with bcrypt. Unknown users are checked against a dummy hash, the number of
    parallel checks is limited, failed attempts are delayed, with a growing wait for each account.
  - One-time codes (RFC 6238) for each account, each valid only once; recovery codes only as a hash. The secret of the
    one-time codes is readable in the database. The nodes of a cluster do not exchange used codes: a code is briefly
    valid a second time on the other node.
  - CSRF token for each session.
- **Process:** The service refuses to start as root. `unveil` exposes only the required paths,
  `pledge` permits only `stdio rpath wpath cpath fattr flock inet proc exec`.
- **External programs** are called with an explicit argument list, never through a shell.
- **syslog-ng** runs as `_syslogng` without root privileges, as do the check of the
  configuration and the control commands. The service runs only the certificate helper as root.
- **Residual risk (inherent):** `_sysloggate` may write a file that syslog-ng reads. Whoever
  compromises the web process can therefore inject configuration and act as `_syslogng`: read,
  falsify or redirect messages and read the private TLS keys. This path does not give root
  privileges. The input checks, pledge and unveil, and restricting the web interface to the
  management network counter this.
- **Data protection:** The journal, database and buffers contain message texts and thus
  possibly personal data. The database keeps accepted
  messages for 24 hours and rejected ones for 30 days by default; newsyslog deletes the archives of the journal.

## Build

The shared packages come from [libgate](https://github.com/fromix-de/libgate). A release pins
their version in `go.mod`. To develop both together, place the repositories side by side and
connect them with a Go workspace (`go.work`).

Go 1.27 or later is required. A C compiler is not needed.

```sh
cp "$(go list -m -f '{{.Dir}}' github.com/fromix-de/libgate)/release/install-lib.sh" deploy/ &&
go vet ./... && go test ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 govulncheck ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o deploy/sysloggate ./cmd/sysloggate
```

`deploy/install.sh` installs the binary from the same directory. On Windows,
`.\build.ps1 -Version 1.0.0` creates the release bundle with the checksum list `SHA256` in
`build\release`; the text of the version is in `release-notes`. On the separate OpenBSD signing
host, `ksh sign-release.ksh /path/fromix-sysloggate-1.sec` signs the list; the script is in
`libgate` under `release`, and the public key must be next to the secret one. `SHA256.sig` is
published as well.

### Screenshots of this manual

The pictures come from an instance with invented sample data (`internal/web/demo_test.go`), so that they contain no
details of real networks. After changes to the interface this command takes all or single pictures again; it needs Go,
Node.js and Chrome:

```sh
node docs/images/capture.mjs
node docs/images/capture.mjs overview log
```

## Test status

Tested as an appliance in a lab with VirtualBox:

- Installation from the medium, first start with all patches of OpenBSD, reboot
- Reception over UDP, TCP and TLS (also with a client certificate), redirection of port 514, RFC 3164 and RFC 5424
- Detecting, approving, ignoring, expiry, size and rate limits, restriction to listeners
- Forwarding over TCP and TLS with an own CA and a client certificate, buffer while the target is down and across a
  restart, warning for a failing target
- Pair of two nodes: pairing, synchronization, planned change without loss, failure of the master and return
- Full backup and restore, rotation of the journal, system pages, SNMPv3, system documentation

Without gateOS, installation and update with `install.sh` were also tested on OpenBSD 8.0.

Not tested are operation on real hardware, load and long-term operation, and the download of a release from the
internet.
