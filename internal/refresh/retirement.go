package refresh

import (
	"errors"

	"github.com/Ati054/xroute-openwrt/internal/xray"
)

var ErrRetirementDeliveryPending = errors.New("previous publication awaits cleanup queue acknowledgement")

// PeekRetirement lends the single pending delivery without dropping ownership.
// The daemon's queue owner inserts it before acknowledging its stable key.
// Apply cannot start another switch until that transfer has completed.
func (s *Service) PeekRetirement() xray.RetirementIntent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.retirements) == 0 {
		return nil
	}
	return s.retirements[0]
}

func (s *Service) AcknowledgeRetirement(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.retirements) == 0 || s.retirements[0].Key() != key {
		return false
	}
	s.retirements = s.retirements[1:]
	return true
}
