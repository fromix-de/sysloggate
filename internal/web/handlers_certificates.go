package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/validate"
	"github.com/fromix-de/libgate/webui"
	"github.com/fromix-de/sysloggate/internal/store"
	"github.com/fromix-de/sysloggate/internal/tlscert"
)

// The certificates are a tab of the settings; their actions take effect at
// once.
const (
	certificatesPath = "/settings/certificates"
	certificatesPage = "/settings?tab=certificates"
)

// slotView is a certificate prepared for display.
type slotView struct {
	Slot     tlscert.Slot
	Status   tlscert.SlotStatus
	Expired  bool
	Expiring bool
	Days     int
	KeyTypes []string
	// CommonName prefills the CSR form.
	CommonName string
}

// certState is the state of a certificate or CA as shown on the page.
type certState string

const (
	certInstalled certState = "installed"
	certExpiring  certState = "expiring"
	certExpired   certState = "expired"
	certProblem   certState = "problem"
	// certMissing is not set up, certNeeded is missing although a listener
	// or target uses it.
	certMissing certState = "missing"
	certNeeded  certState = "needed"
)

// Warning reports whether the state needs attention.
func (c certState) Warning() bool { return c != certInstalled && c != certMissing }

// certView is one of the four certificates and CAs of the page.
type certView struct {
	// Name is that of the slot or bundle, Number connects the card with the
	// overview.
	Name   string
	Number int
	State  certState
	// Users are the names of the listeners or targets that use it.
	Users []string
	// Slot is set for a certificate with its own key, Bundle for a CA.
	Slot   *slotView
	Bundle *tlscert.BundleStatus
}

// Title returns the key of the name.
func (v certView) Title() string {
	if v.Slot != nil {
		return "tls.slot." + v.Name
	}
	return "tls.bundle." + v.Name
}

// StateKey returns the key of the state as a short text.
func (v certView) StateKey() string {
	if v.State == certExpiring {
		return "overview.cert_expires"
	}
	return "tls.state." + string(v.State)
}

type certContext struct {
	Page webui.Page
	View certView
}

// certSide are the certificates of one direction: receiving or forwarding.
type certSide struct {
	Name  string
	Certs []certView
}

// certificatesTab is the data of the settings tab "certificates".
type certificatesTab struct {
	Sides []certSide
	// Error is set when the helper did not answer.
	Error     string
	CheckedAt time.Time
}

func (s *Server) slotView(slot tlscert.Slot, status tlscert.SlotStatus, now time.Time) slotView {
	view := slotView{Slot: slot, Status: status, KeyTypes: cert.KeyTypes, CommonName: s.Hostname}
	if status.Cert != nil {
		warn := time.Duration(s.live.Values().Anomalies.Certificate.WarnDays) * 24 * time.Hour
		view.Expired = now.After(status.Cert.NotAfter)
		view.Expiring = !view.Expired && status.ExpiresWithin(now, warn)
		view.Days = int(status.Cert.NotAfter.Sub(now) / (24 * time.Hour))
	}
	return view
}

func (s *Server) loadCertificatesTab(r *http.Request) (any, error) {
	status, err := s.certs.Status(r.Context())
	data := certificatesTab{CheckedAt: status.CheckedAt}
	if err != nil {
		s.Logger.Warn("reading the certificate status failed", "error", err)
		data.Error = err.Error()
	}
	data.Sides, err = s.certSides(r.Context(), status)
	return data, err
}

// certSides describes the certificates in the order of the message flow,
// with the enabled listeners and targets that use them.
func (s *Server) certSides(ctx context.Context, status tlscert.Status) ([]certSide, error) {
	policy, err := s.store.Q().LoadPolicy(ctx, s.Now())
	if err != nil {
		return nil, err
	}
	var server, sources, targets, client []string
	for _, listener := range policy.Listeners {
		if listener.Transport == store.TransportTLS {
			server = append(server, listener.Name)
		}
		if listener.ClientCert {
			sources = append(sources, listener.Name)
		}
	}
	for _, target := range policy.Targets {
		if target.OwnCA {
			targets = append(targets, target.Name)
		}
		if target.ClientCert {
			client = append(client, target.Name)
		}
	}
	slot := func(number int, name tlscert.Slot, users []string) certView {
		view := s.slotView(name, status.Slots[name], s.Now())
		return certView{Name: string(name), Number: number, Users: users, Slot: &view,
			State: stateOf(view.Status.Found, view.Status.Problem, view.Expired, view.Expiring, users)}
	}
	bundle := func(number int, name tlscert.Bundle, users []string) certView {
		view := status.Bundles[name]
		return certView{Name: string(name), Number: number, Users: users, Bundle: &view,
			State: stateOf(view.Found, view.Problem, false, false, users)}
	}
	return []certSide{
		{Name: "receive", Certs: []certView{slot(1, tlscert.Server, server), bundle(2, tlscert.Sources, sources)}},
		{Name: "forward", Certs: []certView{bundle(3, tlscert.Targets, targets), slot(4, tlscert.Client, client)}},
	}, nil
}

func stateOf(found bool, problem string, expired, expiring bool, users []string) certState {
	switch {
	case problem != "":
		return certProblem
	case !found && len(users) > 0:
		return certNeeded
	case !found:
		return certMissing
	case expired:
		return certExpired
	case expiring:
		return certExpiring
	default:
		return certInstalled
	}
}

func (s *Server) handleRefreshCertificates(w http.ResponseWriter, r *http.Request) {
	_, err := s.certs.Refresh(r.Context())
	s.Answer(w, r, certificatesPage, s.helperError("status", err), "certificate_refresh")
}

// helperError logs an error of the helper, whose text may name system
// paths, and replaces it with one the page can show. The reasons to reject a
// certificate or a CA bundle have texts of their own.
func (s *Server) helperError(action string, err error) error {
	if err == nil {
		return nil
	}
	s.Logger.Warn("certificate action failed", "action", action, "error", err)
	for _, reason := range []error{tlscert.ErrBundleContent, tlscert.ErrBundleNotCA, tlscert.ErrBundleCount, cert.Refused(err)} {
		if reason != nil && errors.Is(err, reason) {
			return reason
		}
	}
	return errCertificate
}

// handleCertificate runs one action of the certificate helper. syslog-ng
// loads a replaced certificate or CA at once.
func (s *Server) handleCertificate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name, action := r.PathValue("name"), r.PathValue("action")
	slot, bundle := tlscert.Slot(name), tlscert.Bundle(name)
	var run func() error
	details, reload := name, false
	switch {
	case action == tlscert.ActionCSR && slices.Contains(tlscert.Slots, slot):
		request, err := csrRequest(r, slot)
		if err != nil {
			s.Fail(w, r, certificatesPage, err)
			return
		}
		details += fmt.Sprintf(" cn=%q key=%s", request.CommonName, request.KeyType)
		run = func() error { return s.certs.CreateCSR(ctx, request) }
	case action == tlscert.ActionDiscard && slices.Contains(tlscert.Slots, slot):
		run = func() error { return s.certs.Discard(ctx, slot) }
	case action == tlscert.ActionInstall && slices.Contains(tlscert.Slots, slot),
		action == tlscert.ActionTrust && slices.Contains(tlscert.Bundles, bundle):
		upload, err := webui.ReadCertificateUpload(r)
		if err != nil {
			s.Fail(w, r, certificatesPage, err)
			return
		}
		reload = true
		run = func() error {
			if action == tlscert.ActionTrust {
				return s.certs.Trust(ctx, bundle, upload)
			}
			return s.certs.Install(ctx, slot, upload)
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err := s.helperError(action, run()); err != nil {
		s.Fail(w, r, certificatesPage, err)
		return
	}
	if err := s.Audit(ctx, s.store.Q(), r, "certificate."+action, details); err != nil {
		s.Logger.Error("audit failed", "error", err)
	}
	var err error
	if reload {
		err = s.reloadCertificates(ctx)
	}
	s.Answer(w, r, certificatesPage, err, "certificate_"+action)
}

// reloadCertificates makes syslog-ng load replaced files. Without a listener
// or target that uses TLS there is nothing to load.
func (s *Server) reloadCertificates(ctx context.Context) error {
	policy, err := s.store.Q().LoadPolicy(ctx, s.Now())
	if err != nil || !policy.UsesTLS() {
		return err
	}
	return s.applier.Reload(ctx)
}

// csrRequest reads the CSR form. Names are separated by commas or spaces;
// IP addresses become IP entries, everything else must be a host name.
func csrRequest(r *http.Request, slot tlscert.Slot) (tlscert.CSRRequest, error) {
	request := tlscert.CSRRequest{Slot: slot, CommonName: strings.TrimSpace(r.PostFormValue("common_name")),
		Organization: strings.TrimSpace(r.PostFormValue("organization")), KeyType: r.PostFormValue("key_type")}
	for _, name := range strings.FieldsFunc(r.PostFormValue("names"), func(c rune) bool { return c == ',' || c == ' ' }) {
		if address, err := netip.ParseAddr(name); err == nil {
			request.Addresses = append(request.Addresses, address)
			continue
		}
		host, err := validate.Hostname(name)
		if err != nil {
			return request, err
		}
		request.DNSNames = append(request.DNSNames, host)
	}
	if err := request.Validate(); err != nil {
		return request, fmt.Errorf("%w: %v", webui.ErrInvalidInput, err)
	}
	return request, nil
}

// handleDownloadCSR returns the pending certificate signing request.
func (s *Server) handleDownloadCSR(w http.ResponseWriter, r *http.Request) {
	slot := tlscert.Slot(r.PathValue("slot"))
	status, err := s.certs.Status(r.Context())
	if err != nil {
		s.ServerError(w, r, err)
		return
	}
	pending := status.Slots[slot].Pending
	if pending == nil || pending.CSR == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkcs10")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.csr"`, s.Product.Info.Service, slot))
	_, _ = io.WriteString(w, pending.CSR)
}
