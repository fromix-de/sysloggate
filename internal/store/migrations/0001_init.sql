-- Filter and limits of a group. Every approved source is in exactly one
-- group.
CREATE TABLE group_policies (
    group_id   INTEGER PRIMARY KEY REFERENCES groups (id) ON DELETE CASCADE,
    mode       TEXT    NOT NULL CHECK (mode IN ('rfc5424', 'rfc3164', 'tolerant')),
    max_size   INTEGER NOT NULL,
    rate_limit INTEGER NOT NULL,
    profile    TEXT    NOT NULL DEFAULT ''
);

-- Approval of a source. mode overrides that of the group; '' inherits it.
-- active is cleared when a temporary approval ends.
CREATE TABLE sources (
    client_id   INTEGER PRIMARY KEY REFERENCES clients (id) ON DELETE CASCADE,
    mode        TEXT    NOT NULL DEFAULT '' CHECK (mode IN ('', 'rfc5424', 'rfc3164', 'tolerant')),
    active      INTEGER NOT NULL DEFAULT 1,
    expires_at  INTEGER NOT NULL DEFAULT 0,
    approved_by TEXT    NOT NULL,
    approved_at INTEGER NOT NULL
);

-- Unknown sources that stay blocked without appearing as an open task.
CREATE TABLE ignored_sources (
    id         INTEGER PRIMARY KEY,
    address    TEXT    NOT NULL UNIQUE,
    note       TEXT    NOT NULL DEFAULT '',
    created_by TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE listeners (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    transport   TEXT    NOT NULL CHECK (transport IN ('udp', 'tcp', 'tls')),
    address     TEXT    NOT NULL,
    port        INTEGER NOT NULL,
    framing     TEXT    NOT NULL CHECK (framing IN ('newline', 'octet')),
    client_cert INTEGER NOT NULL DEFAULT 0,
    enabled     INTEGER NOT NULL DEFAULT 1
);

-- TCP and TLS share the ports, UDP has its own.
CREATE UNIQUE INDEX listeners_endpoint ON listeners (transport = 'udp', address, port);

-- Listeners a group may send to; without entries all of them.
CREATE TABLE group_listeners (
    group_id    INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    listener_id INTEGER NOT NULL REFERENCES listeners (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, listener_id)
) WITHOUT ROWID;

-- min_severity: the least severe messages the target gets, as a keyword; empty
-- for all.
CREATE TABLE targets (
    id           INTEGER PRIMARY KEY,
    name         TEXT    NOT NULL UNIQUE,
    host         TEXT    NOT NULL,
    port         INTEGER NOT NULL,
    transport    TEXT    NOT NULL CHECK (transport IN ('udp', 'tcp', 'tls')),
    own_ca       INTEGER NOT NULL DEFAULT 0,
    client_cert  INTEGER NOT NULL DEFAULT 0,
    buffer_mb    INTEGER NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    min_severity TEXT    NOT NULL DEFAULT ''
        CHECK (min_severity IN ('', 'emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info'))
);

-- Groups whose messages a target gets; without entries those of all groups.
CREATE TABLE target_groups (
    target_id INTEGER NOT NULL REFERENCES targets (id) ON DELETE CASCADE,
    group_id  INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (target_id, group_id)
) WITHOUT ROWID;

-- targets: ids of the targets the message was handed to, separated by commas;
-- empty when there was none, NULL for messages that were not accepted.
CREATE TABLE messages (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    listener_id INTEGER NOT NULL,
    address     TEXT    NOT NULL,
    verdict     TEXT    NOT NULL,
    reason      TEXT    NOT NULL DEFAULT '',
    facility    INTEGER NOT NULL,
    severity    INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    program     TEXT    NOT NULL,
    size        INTEGER NOT NULL,
    text        TEXT    NOT NULL,
    targets     TEXT
);
CREATE INDEX messages_time ON messages (ts_ms);
CREATE INDEX messages_address ON messages (address, id);
CREATE INDEX messages_verdict ON messages (verdict, id);

-- Hourly counts. facility and severity are -1 for messages that were not
-- parsed.
CREATE TABLE stats_messages (
    hour        INTEGER NOT NULL,
    address     TEXT    NOT NULL,
    listener_id INTEGER NOT NULL,
    verdict     TEXT    NOT NULL,
    reason      TEXT    NOT NULL,
    facility    INTEGER NOT NULL,
    severity    INTEGER NOT NULL,
    messages    INTEGER NOT NULL,
    PRIMARY KEY (hour, address, listener_id, verdict, reason, facility, severity)
) WITHOUT ROWID;

-- Protocol errors marked as settled. Messages up to settled_ms no longer
-- appear as an open task; a later one with the same reason does.
CREATE TABLE settled_errors (
    address    TEXT    NOT NULL,
    reason     TEXT    NOT NULL,
    settled_ms INTEGER NOT NULL,
    PRIMARY KEY (address, reason)
) WITHOUT ROWID;

-- Profiles created by administrators, next to those that come with the
-- program. A group refers to one as "custom-<id>".
CREATE TABLE custom_profiles (
    id         INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    mode       TEXT    NOT NULL CHECK (mode IN ('rfc5424', 'rfc3164', 'tolerant')),
    max_size   INTEGER NOT NULL,
    rate_limit INTEGER NOT NULL,
    hint       TEXT    NOT NULL DEFAULT ''
);

-- What is known about the transmission to a target. The row outlives the
-- target, so that old messages keep its name and the id is not used again.
CREATE TABLE target_delivery (
    target_id  INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL,
    -- Every message received up to this time has left syslog-ng.
    sent_ms    INTEGER NOT NULL DEFAULT 0,
    -- The last counters of syslog-ng; sampled_ms is 0 without any.
    sampled_ms INTEGER NOT NULL DEFAULT 0,
    written    INTEGER NOT NULL DEFAULT 0,
    queued     INTEGER NOT NULL DEFAULT 0,
    dropped    INTEGER NOT NULL DEFAULT 0
);

-- Periods in which messages to a target were lost. syslog-ng does not tell
-- which ones.
CREATE TABLE delivery_gaps (
    target_id INTEGER NOT NULL,
    from_ms   INTEGER NOT NULL,
    to_ms     INTEGER NOT NULL,
    PRIMARY KEY (target_id, from_ms)
) WITHOUT ROWID;
