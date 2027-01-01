package tlscert

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/certhelper"
	"github.com/fromix-de/libgate/rootfile"
	"github.com/fromix-de/sysloggate/internal/config"
)

// Helper actions, the last argument of "sysloggate tls <action>". Each one
// needs its own doas.conf rule.
const (
	ActionStatus  = "status"
	ActionCSR     = "csr"
	ActionInstall = "install"
	ActionDiscard = "discard"
	ActionTrust   = "trust"
)

// ActionReload makes syslog-ng read the certificates again. gatectl runs it as
// root after it replaced the files on the passive node of a pair; there is no
// doas.conf rule for it.
const ActionReload = "reload"

// The reload goes through the rc.d script, which finds syslog-ng in every
// routing domain.
const (
	rcctl   = "/usr/sbin/rcctl"
	service = "sysloggate_ng"
)

// Actions lists the helper actions of the service.
var Actions = []string{ActionStatus, ActionCSR, ActionInstall, ActionDiscard, ActionTrust}

// reasons are the errors the client recognises in the answer of the helper.
var reasons = append([]error{ErrBundleContent, ErrBundleNotCA, ErrBundleCount}, cert.RefusalReasons...)

// Permissions of the files. They belong to root; the group of syslog-ng may
// read the keys in use, but no pending ones.
const (
	keyMode    os.FileMode = 0o440
	publicMode os.FileMode = 0o444
)

// RunHelper executes one action as root and writes the answer to out. Errors
// of the action are part of the answer; the returned error is for failures
// to answer at all.
func RunHelper(cfg config.Config, action string, in io.Reader, out io.Writer) error {
	// The primary group of the account of syslog-ng may read the keys.
	owner, err := certhelper.LookupOwner(cfg.SyslogNG.User)
	if err != nil {
		return err
	}
	if action == ActionReload {
		ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
		defer cancel()
		return rootfile.Run(ctx, rcctl, "reload", service)
	}
	return helper{files: Files{Dir: cfg.TLS.Dir}, now: time.Now(), gid: owner.GID}.answer(action, in, out)
}

type helper struct {
	files    Files
	now      time.Time
	uid, gid int // owner and group of the files
}

func (h helper) answer(action string, in io.Reader, out io.Writer) error {
	var err error
	switch action {
	case ActionStatus:
	case ActionCSR:
		err = h.createCSR(in)
	case ActionInstall:
		err = h.install(in)
	case ActionDiscard:
		err = h.discard(in)
	case ActionTrust:
		err = h.trust(in)
	default:
		return fmt.Errorf("unknown tls action %q", action)
	}
	return certhelper.Answer(out, h.status(), err, reasons...)
}

func (h helper) status() Status {
	status := Status{Slots: map[Slot]SlotStatus{}, Bundles: map[Bundle]BundleStatus{}, CheckedAt: h.now}
	for _, slot := range Slots {
		status.Slots[slot] = h.slotStatus(slot)
	}
	for _, bundle := range Bundles {
		status.Bundles[bundle] = h.bundleStatus(bundle)
	}
	return status
}

// slotStatus inspects the files of a certificate. A missing certificate is
// not a problem: it is just not set up.
func (h helper) slotStatus(slot Slot) SlotStatus {
	var status SlotStatus
	var err error
	if status.Pending, err = h.files.pending(slot).Read(); err != nil {
		status.Problem = err.Error()
		return status
	}
	certFile, keyFile := h.files.Certificate(slot)
	certData, err := rootfile.ReadLimited(certFile, cert.MaxPEMBytes)
	if errors.Is(err, os.ErrNotExist) {
		return status
	}
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	keyData, err := rootfile.ReadLimited(keyFile, cert.MaxPEMBytes)
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	certificate, checks, err := cert.Inspect(certData, keyData, h.now)
	if err != nil {
		status.Problem = err.Error()
		return status
	}
	for _, check := range checks {
		if check.Name == cert.CheckKeyMatch && !check.OK {
			status.Problem = "the key does not belong to the certificate"
			return status
		}
	}
	status.Found, status.Cert = true, certificate
	return status
}

func (h helper) bundleStatus(bundle Bundle) BundleStatus {
	data, err := rootfile.ReadLimited(h.files.Bundle(bundle), cert.MaxPEMBytes)
	if errors.Is(err, os.ErrNotExist) {
		return BundleStatus{}
	}
	if err != nil {
		return BundleStatus{Problem: err.Error()}
	}
	certificates, _, err := parseBundle(data, h.now)
	if err != nil {
		return BundleStatus{Problem: err.Error()}
	}
	return BundleStatus{Found: true, Certificates: certificates}
}

// createCSR writes a new pending key and CSR. An existing pending pair is
// replaced; the active certificate stays untouched.
func (h helper) createCSR(in io.Reader) error {
	var request CSRRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	if err := request.Validate(); err != nil {
		return err
	}
	keyPEM, csrPEM, err := cert.NewHostCSR(request.host())
	if err != nil {
		return err
	}
	return h.files.pending(request.Slot).Write(keyPEM, csrPEM, h.uid)
}

// install puts the uploaded certificate and the pending key in place. The
// previous files are restored when one of them cannot be written.
func (h helper) install(in io.Reader) error {
	var request installRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	usage, ok := request.Slot.usage()
	if !ok {
		return fmt.Errorf("unknown certificate %q", request.Slot)
	}
	pending := h.files.pending(request.Slot)
	keyPEM, err := pending.ReadKey()
	if err != nil {
		return err
	}
	certPEM, err := cert.PrepareHost([]byte(request.Certificate), keyPEM, usage, h.now)
	if err != nil {
		return err
	}
	certFile, keyFile := h.files.Certificate(request.Slot)
	if err := rootfile.Replace([]rootfile.File{h.file(certFile, certPEM, publicMode), h.file(keyFile, keyPEM, keyMode)}, nil); err != nil {
		return err
	}
	return pending.Discard()
}

func (h helper) file(path string, data []byte, mode os.FileMode) rootfile.File {
	return rootfile.File{Path: path, Data: data, Mode: mode, UID: h.uid, GID: h.gid}
}

func (h helper) discard(in io.Reader) error {
	var request discardRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	if _, ok := request.Slot.usage(); !ok {
		return fmt.Errorf("unknown certificate %q", request.Slot)
	}
	return h.files.pending(request.Slot).Discard()
}

// trust replaces a CA bundle.
func (h helper) trust(in io.Reader) error {
	var request trustRequest
	if err := certhelper.Decode(in, &request); err != nil {
		return err
	}
	if !request.Bundle.valid() {
		return fmt.Errorf("unknown CA bundle %q", request.Bundle)
	}
	_, clean, err := parseBundle([]byte(request.Certificates), h.now)
	if err != nil {
		return err
	}
	return rootfile.Replace([]rootfile.File{h.file(h.files.Bundle(request.Bundle), clean, publicMode)}, nil)
}
