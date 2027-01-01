package tlscert

import (
	"context"
	"time"

	"github.com/fromix-de/libgate/certhelper"
)

// Service calls the certificate helper and keeps the state it reported last.
type Service struct {
	*certhelper.Client[Status]
}

const helperTimeout = 30 * time.Second

// NewService returns a client of the helper that reads the configuration file
// at configPath.
func NewService(run certhelper.Runner, configPath string) *Service {
	return &Service{certhelper.NewClient[Status](run, configPath, reasons...)}
}

// Doas returns the runner that starts helper as root.
func Doas(path, helper string) certhelper.Runner {
	return certhelper.Doas(path, helper, helperTimeout)
}

// Refresh asks the helper for the current state.
func (s *Service) Refresh(ctx context.Context) (Status, error) {
	return s.Call(ctx, ActionStatus, nil)
}

// Status returns the last known state, asking the helper when there is
// none.
func (s *Service) Status(ctx context.Context) (Status, error) {
	if status, known := s.Cached(); known {
		return status, nil
	}
	return s.Refresh(ctx)
}

func (s *Service) change(ctx context.Context, action string, request any) error {
	_, err := s.Call(ctx, action, request)
	return err
}

// CreateCSR creates a new pending key and CSR.
func (s *Service) CreateCSR(ctx context.Context, request CSRRequest) error {
	if err := request.Validate(); err != nil {
		return err
	}
	return s.change(ctx, ActionCSR, request)
}

// Install installs the signed certificate for the pending key of a slot.
func (s *Service) Install(ctx context.Context, slot Slot, certPEM []byte) error {
	return s.change(ctx, ActionInstall, installRequest{Slot: slot, Certificate: string(certPEM)})
}

// Discard removes the pending key and CSR of a slot.
func (s *Service) Discard(ctx context.Context, slot Slot) error {
	return s.change(ctx, ActionDiscard, discardRequest{Slot: slot})
}

// Trust replaces a CA bundle.
func (s *Service) Trust(ctx context.Context, bundle Bundle, certificates []byte) error {
	return s.change(ctx, ActionTrust, trustRequest{Bundle: bundle, Certificates: string(certificates)})
}
