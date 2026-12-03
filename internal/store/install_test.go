package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckInstall(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db := NewMemory()
	db.EnsureTenant(ctx, "t", "t")

	// A fresh install gets one ID in both places, and keeps it.
	id, err := CheckInstall(ctx, db, "t", dir, false)
	if err != nil || id == "" {
		t.Fatalf("fresh: %q %v", id, err)
	}
	if again, err := CheckInstall(ctx, db, "t", dir, false); err != nil || again != id {
		t.Fatalf("restart: %q %v", again, err)
	}

	// An upgrade that comes up on a new, empty database is refused...
	empty := NewMemory()
	if _, err := CheckInstall(ctx, empty, "t", dir, false); !errors.Is(err, ErrInstallMismatch) {
		t.Fatalf("empty database: %v", err)
	}
	// ...unless the admin says so, and then the ID carries over.
	if got, err := CheckInstall(ctx, empty, "t", dir, true); err != nil || got != id {
		t.Fatalf("allowed: %q %v", got, err)
	}

	// A new data directory with the old database is refused too.
	if _, err := CheckInstall(ctx, db, "t", t.TempDir(), false); !errors.Is(err, ErrInstallMismatch) {
		t.Fatalf("new data dir: %v", err)
	}
	// Two different installations never mix.
	other := t.TempDir()
	os.WriteFile(filepath.Join(other, InstallFile), []byte("someone-else\n"), 0o600)
	if _, err := CheckInstall(ctx, db, "t", other, true); !errors.Is(err, ErrInstallMismatch) {
		t.Fatalf("mismatch: %v", err)
	}

	// A server from before install IDs: a device CA and an empty database
	// is refused, a CA with devices is adopted.
	legacy := t.TempDir()
	os.WriteFile(filepath.Join(legacy, "ca.crt"), []byte("x"), 0o600)
	if _, err := CheckInstall(ctx, NewMemory(), "t", legacy, false); !errors.Is(err, ErrInstallMismatch) {
		t.Fatalf("legacy empty: %v", err)
	}
	full := NewMemory()
	full.EnsureTenant(ctx, "t", "t")
	full.PutProfile(ctx, "t", &Profile{Name: "p", Enforcement: "report"})
	if _, err := CheckInstall(ctx, full, "t", legacy, false); err != nil {
		t.Fatalf("legacy with data: %v", err)
	}
}
