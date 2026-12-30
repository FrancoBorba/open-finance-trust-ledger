package oauth

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMarkUsed(t *testing.T) {
	used := NewUsedIDs()
	validUntil := time.Now().Add(time.Minute)

	// The order matters: each step depends on what the previous ones recorded.
	steps := []struct {
		name     string
		clientID string
		jti      string
		want     bool
	}{
		{"first use", "app-gestao", "id-1", true},
		{"same jti again", "app-gestao", "id-1", false},
		{"another jti", "app-gestao", "id-2", true},
		{"same jti from another client", "app-credito", "id-1", true},
	}

	for _, step := range steps {
		if got := used.MarkUsed(step.clientID, step.jti, validUntil); got != step.want {
			t.Errorf("%s: MarkUsed = %v, want %v", step.name, got, step.want)
		}
	}
}

func TestMarkUsedForgetsOnlyExpired(t *testing.T) {
	// Inside synctest the clock is fake: Sleep moves it forward instantly.
	synctest.Test(t, func(t *testing.T) {
		used := NewUsedIDs()
		validUntil := time.Now().Add(time.Minute)

		if !used.MarkUsed("app-gestao", "id-1", validUntil) {
			t.Fatal("first use was refused")
		}

		time.Sleep(time.Minute - time.Second)
		if used.MarkUsed("app-gestao", "id-1", validUntil) {
			t.Error("accepted a second use one second before it expired")
		}

		time.Sleep(time.Second)
		if used.MarkUsed("app-gestao", "id-1", validUntil) {
			t.Error("accepted a second use after it expired")
		}
		if n := len(used.validUntil); n != 0 {
			t.Errorf("still remembers %d expired assertions, want 0", n)
		}
	})
}

func TestMarkUsedSimultaneously(t *testing.T) {
	used := NewUsedIDs()
	validUntil := time.Now().Add(time.Minute)

	var accepted atomic.Int32
	var requests sync.WaitGroup
	start := make(chan struct{})
	for range 100 {
		requests.Go(func() {
			<-start // hold every request, then release them together
			if used.MarkUsed("app-gestao", "id-1", validUntil) {
				accepted.Add(1)
			}
		})
	}
	close(start)
	requests.Wait()

	if n := accepted.Load(); n != 1 {
		t.Errorf("%d requests were accepted, want exactly 1", n)
	}
}
