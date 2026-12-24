package auth_test

import (
	"context"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// An active session outlives a short idle limit; an idle one does not.
func TestShortIdleLimitKeepsActiveSessions(t *testing.T) {
	if testing.Short() {
		t.Skip("waits a few seconds")
	}
	ctx := context.Background()
	s := &auth.Sessions{Store: store.NewMemory(), TTL: time.Minute, Idle: 3 * time.Second}
	busy, _, err := s.Create(ctx, "u1", "", "", "password")
	if err != nil {
		t.Fatal(err)
	}
	idle, _, _ := s.Create(ctx, "u1", "", "", "password")
	for i := 0; i < 4; i++ {
		time.Sleep(1200 * time.Millisecond)
		if _, err := s.Lookup(ctx, busy); err != nil {
			t.Fatalf("the active session lapsed after %d lookups: %v", i, err)
		}
	}
	if _, err := s.Lookup(ctx, idle); err == nil {
		t.Fatal("the idle session should have lapsed")
	}
}
