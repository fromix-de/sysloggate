package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"time"

	core "github.com/fromix-de/libgate/store"
	"github.com/fromix-de/libgate/validate"
)

// Transports of listeners and targets.
const (
	TransportUDP = "udp"
	TransportTCP = "tcp"
	TransportTLS = "tls"
)

// Transports lists the transports in display order.
var Transports = []string{TransportTLS, TransportTCP, TransportUDP}

// Framing of a stream: how messages are separated.
const (
	FramingOctet   = "octet"   // octet counting, RFC 6587 and RFC 5425
	FramingNewline = "newline" // one message per line
)

// Framings lists the framings in display order.
var Framings = []string{FramingOctet, FramingNewline}

var (
	// ErrInvalidEndpoint: address, port, transport or framing is not valid.
	ErrInvalidEndpoint = errors.New("invalid address, port or transport")
	// ErrPrivilegedPort: syslog-ng runs without root privileges and cannot
	// open the port.
	ErrPrivilegedPort = errors.New("listeners need a port of at least 1024")
	// ErrListenerInUse: a group may only use this listener. Deleting it
	// would open all listeners to the group.
	ErrListenerInUse = errors.New("a group is restricted to this listener")
)

// MaxBufferMB limits the disk buffer of one target.
const MaxBufferMB = 100_000

// Listener is an address syslog-ng receives messages on.
type Listener struct {
	ID        int64
	Name      string
	Transport string
	Address   string
	Port      int
	Framing   string
	// ClientCert requires a certificate of the senders' CA (TLS only).
	ClientCert bool
	Enabled    bool
}

// Endpoint returns transport, address and port for display.
func (l Listener) Endpoint() string { return endpoint(l.Transport, l.Address, l.Port) }

func endpoint(transport, host string, port int) string {
	return transport + " " + net.JoinHostPort(host, strconv.Itoa(port))
}

// firstPort is the first port a process without root privileges may open.
const firstPort = 1024

// SamePlace reports whether both listeners need the same port: TCP and TLS
// share theirs, UDP has its own (index listeners_endpoint).
func (l Listener) SamePlace(other Listener) bool {
	return (l.Transport == TransportUDP) == (other.Transport == TransportUDP) && l.Address == other.Address && l.Port == other.Port
}

// Validate checks the values. With UDP every datagram is one message.
func (l Listener) Validate() error {
	if !validAddress(l.Address) || !validPort(l.Port) || !slices.Contains(Transports, l.Transport) || !slices.Contains(Framings, l.Framing) {
		return ErrInvalidEndpoint
	}
	if l.Transport == TransportUDP && l.Framing != FramingNewline || l.ClientCert && l.Transport != TransportTLS {
		return ErrInvalidEndpoint
	}
	if l.Port < firstPort {
		return ErrPrivilegedPort
	}
	_, err := validate.Name(l.Name)
	return err
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

// validAddress accepts IP addresses in canonical form without a zone.
func validAddress(value string) bool {
	address, err := netip.ParseAddr(value)
	return err == nil && address.Zone() == "" && address.String() == value
}

const listenerColumns = "id, name, transport, address, port, framing, client_cert, enabled"

func scanListener(row scanner) (Listener, error) {
	var l Listener
	err := row.Scan(&l.ID, &l.Name, &l.Transport, &l.Address, &l.Port, &l.Framing, &l.ClientCert, &l.Enabled)
	return l, err
}

// ListListeners returns all listeners ordered by id.
func (q Queries) ListListeners(ctx context.Context) ([]Listener, error) {
	return list(ctx, q, "list listeners", scanListener, "SELECT "+listenerColumns+" FROM listeners ORDER BY id")
}

// ListenerByID returns one listener.
func (q Queries) ListenerByID(ctx context.Context, id int64) (Listener, error) {
	listener, err := scanListener(q.q.QueryRowContext(ctx, "SELECT "+listenerColumns+" FROM listeners WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Listener{}, ErrNotFound
	}
	return listener, core.Wrap("get listener", err)
}

// CreateListener stores a new listener.
func (q Queries) CreateListener(ctx context.Context, l Listener) (int64, error) {
	if err := l.Validate(); err != nil {
		return 0, err
	}
	id, err := core.InsertID(q.q.ExecContext(ctx,
		"INSERT INTO listeners (name, transport, address, port, framing, client_cert, enabled) VALUES (?, ?, ?, ?, ?, ?, ?)",
		l.Name, l.Transport, l.Address, l.Port, l.Framing, l.ClientCert, l.Enabled))
	return id, core.Wrap("create listener", err)
}

// UpdateListener replaces the values of a listener.
func (q Queries) UpdateListener(ctx context.Context, l Listener) error {
	if err := l.Validate(); err != nil {
		return err
	}
	return q.update(ctx, "update listener",
		"UPDATE listeners SET name = ?, transport = ?, address = ?, port = ?, framing = ?, client_cert = ?, enabled = ? WHERE id = ?",
		l.Name, l.Transport, l.Address, l.Port, l.Framing, l.ClientCert, l.Enabled, l.ID)
}

// DeleteListener removes a listener, unless it is the only one a group is
// restricted to.
func (q Queries) DeleteListener(ctx context.Context, id int64) error {
	restricted, err := q.GroupListeners(ctx)
	if err != nil {
		return err
	}
	for _, listeners := range restricted {
		if len(listeners) == 1 && listeners[0] == id {
			return ErrListenerInUse
		}
	}
	return core.Wrap("delete listener", core.AffectedOne(q.q.ExecContext(ctx, "DELETE FROM listeners WHERE id = ?", id)))
}

// Target is a log server the accepted messages are sent to.
type Target struct {
	ID        int64
	Name      string
	Host      string
	Port      int
	Transport string
	// OwnCA checks the server certificate against the uploaded CA instead of
	// the system's bundle. ClientCert presents the client certificate.
	OwnCA      bool
	ClientCert bool
	// BufferMB is the size of the disk buffer; 0 buffers in memory only.
	BufferMB int
	Enabled  bool
	// Groups are the groups whose messages the target gets, none for all.
	Groups []int64
	// MinSeverity is the keyword of the least severe messages the target
	// gets, "" for all.
	MinSeverity string
}

// Endpoint returns transport, host and port for display.
func (t Target) Endpoint() string { return endpoint(t.Transport, t.Host, t.Port) }

// Validate checks the values.
func (t Target) Validate() error {
	if !validPort(t.Port) || !slices.Contains(Transports, t.Transport) || t.BufferMB < 0 || t.BufferMB > MaxBufferMB ||
		(t.OwnCA || t.ClientCert) && t.Transport != TransportTLS {
		return ErrInvalidEndpoint
	}
	if t.MinSeverity != "" && !slices.Contains(TargetSeverities, t.MinSeverity) {
		return ErrInvalidEndpoint
	}
	if !validAddress(t.Host) {
		if host, err := validate.Hostname(t.Host); err != nil || host != t.Host {
			return validate.ErrInvalidHostname
		}
	}
	_, err := validate.Name(t.Name)
	return err
}

// TargetSeverities are the values of Target.MinSeverity besides "", beginning
// with the most severe one. debug is missing: it stands for all messages.
var TargetSeverities = severityNames[:len(severityNames)-1]

// Serves reports whether the target gets messages of a group.
func (t Target) Serves(groupID int64) bool {
	return len(t.Groups) == 0 || slices.Contains(t.Groups, groupID)
}

// SeverityLimit is the number of the least severe messages the target gets.
func (t Target) SeverityLimit() int {
	if t.MinSeverity == "" {
		return len(severityNames) - 1
	}
	return slices.Index(severityNames[:], t.MinSeverity)
}

const targetColumns = `id, name, host, port, transport, own_ca, client_cert, buffer_mb, enabled, min_severity,
	COALESCE((SELECT group_concat(group_id) FROM (SELECT group_id FROM target_groups WHERE target_id = targets.id ORDER BY group_id)), '')`

func scanTarget(row scanner) (Target, error) {
	var t Target
	var groups string
	err := row.Scan(&t.ID, &t.Name, &t.Host, &t.Port, &t.Transport, &t.OwnCA, &t.ClientCert, &t.BufferMB, &t.Enabled, &t.MinSeverity, &groups)
	if err == nil {
		t.Groups, err = ParseIDs(groups)
	}
	return t, err
}

// ListTargets returns all targets ordered by id.
func (q Queries) ListTargets(ctx context.Context) ([]Target, error) {
	return list(ctx, q, "list targets", scanTarget, "SELECT "+targetColumns+" FROM targets ORDER BY id")
}

// TargetByID returns one target.
func (q Queries) TargetByID(ctx context.Context, id int64) (Target, error) {
	target, err := scanTarget(q.q.QueryRowContext(ctx, "SELECT "+targetColumns+" FROM targets WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	return target, core.Wrap("get target", err)
}

// CreateTarget stores a new target.
func (q Queries) CreateTarget(ctx context.Context, t Target) (int64, error) {
	if err := t.Validate(); err != nil {
		return 0, err
	}
	// The ids of deleted targets are not used again: stored messages refer
	// to them.
	id, err := core.InsertID(q.q.ExecContext(ctx,
		`INSERT INTO targets (id, name, host, port, transport, own_ca, client_cert, buffer_mb, enabled, min_severity)
		 SELECT COALESCE(MAX(target_id), 0) + 1, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM target_delivery`,
		t.Name, t.Host, t.Port, t.Transport, t.OwnCA, t.ClientCert, t.BufferMB, t.Enabled, t.MinSeverity))
	if err != nil {
		return 0, core.Wrap("create target", err)
	}
	if err := q.setTargetGroups(ctx, id, t.Groups); err != nil {
		return 0, err
	}
	return id, q.nameTargetDelivery(ctx, id, t.Name)
}

// UpdateTarget replaces the values of a target at time at.
func (q Queries) UpdateTarget(ctx context.Context, t Target, at time.Time) error {
	if err := t.Validate(); err != nil {
		return err
	}
	old, err := q.TargetByID(ctx, t.ID)
	if err != nil {
		return err
	}
	if old.Endpoint() != t.Endpoint() || old.BufferMB != t.BufferMB || old.Enabled != t.Enabled {
		if err := q.detachTarget(ctx, t.ID, at); err != nil {
			return err
		}
	}
	if err := q.update(ctx, "update target",
		"UPDATE targets SET name = ?, host = ?, port = ?, transport = ?, own_ca = ?, client_cert = ?, buffer_mb = ?, enabled = ?, min_severity = ? WHERE id = ?",
		t.Name, t.Host, t.Port, t.Transport, t.OwnCA, t.ClientCert, t.BufferMB, t.Enabled, t.MinSeverity, t.ID); err != nil {
		return err
	}
	if err := q.setTargetGroups(ctx, t.ID, t.Groups); err != nil {
		return err
	}
	return q.nameTargetDelivery(ctx, t.ID, t.Name)
}

// setTargetGroups replaces the groups whose messages a target gets.
func (q Queries) setTargetGroups(ctx context.Context, id int64, groupIDs []int64) error {
	if _, err := q.q.ExecContext(ctx, "DELETE FROM target_groups WHERE target_id = ?", id); err != nil {
		return fmt.Errorf("clear target groups: %w", err)
	}
	for _, groupID := range groupIDs {
		if _, err := q.q.ExecContext(ctx, "INSERT INTO target_groups (target_id, group_id) VALUES (?, ?)", id, groupID); err != nil {
			return fmt.Errorf("set target group: %w", err)
		}
	}
	return nil
}

// DeleteTarget removes a target at time at.
func (q Queries) DeleteTarget(ctx context.Context, id int64, at time.Time) error {
	if err := q.detachTarget(ctx, id, at); err != nil {
		return err
	}
	return core.Wrap("delete target", core.AffectedOne(q.q.ExecContext(ctx, "DELETE FROM targets WHERE id = ?", id)))
}

// update changes one row. A name that is already taken is a conflict.
func (q Queries) update(ctx context.Context, what, statement string, args ...any) error {
	result, err := q.q.ExecContext(ctx, statement, args...)
	if err != nil && core.IsUniqueViolation(err) {
		return ErrConflict
	}
	return core.Wrap(what, core.AffectedOne(result, err))
}
