package oauth

import (
	"maps"
	"sync"
	"time"
)

// usedID is a pair because two clients may choose the same jti by coincidence.
type usedID struct {
	clientID string
	jti      string
}

// UsedIDs remembers the assertions already accepted, so that a copy is refused.
// It lives in memory: a restart erases it, and two gateways would not share it.
type UsedIDs struct {
	mu         sync.Mutex
	validUntil map[usedID]time.Time
}

func NewUsedIDs() *UsedIDs {
	return &UsedIDs{validUntil: make(map[usedID]time.Time)}
}

// MarkUsed records the jti and reports whether this was its first use.
// validUntil is the moment from which the assertion is refused for its age, so
// there is no need to remember it any longer than that.
//
// Checking and recording share one lock. In separate steps, two simultaneous
// requests could both find the jti unused.
func (u *UsedIDs) MarkUsed(clientID, jti string, validUntil time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()

	now := time.Now()
	maps.DeleteFunc(u.validUntil, func(_ usedID, until time.Time) bool {
		return !now.Before(until)
	})

	// The record of an expired assertion may already be gone, so its absence
	// proves nothing.
	if !now.Before(validUntil) {
		return false
	}

	id := usedID{clientID: clientID, jti: jti}
	if _, used := u.validUntil[id]; used {
		return false
	}
	u.validUntil[id] = validUntil
	return true
}
