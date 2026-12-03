package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// InstallFile holds the installation ID in the server's data directory.
const InstallFile = "install-id"

// ErrInstallMismatch means the database and the data directory don't
// belong to the same server installation, typically because one of them
// is a new, empty volume after an upgrade.
var ErrInstallMismatch = errors.New("database and data directory don't match")

// CheckInstall ties the store to the data directory (which holds the
// device CA) with a shared installation ID, so a server never starts with
// one of them replaced by an empty one: devices would be gone, or could no
// longer connect. A fresh install gets a new ID in both places. allowReset
// accepts a missing half and carries the ID over to it.
func CheckInstall(ctx context.Context, st Store, tenantID, dataDir string, allowReset bool) (string, error) {
	path := filepath.Join(dataDir, InstallFile)
	fileID := ""
	if b, err := os.ReadFile(path); err == nil {
		fileID = strings.TrimSpace(string(b))
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	dbID, err := st.InstallID(ctx)
	if err != nil {
		return "", fmt.Errorf("read install ID from the database: %w", err)
	}
	override := "If this is really what you want, start once with MDM_ALLOW_EMPTY_STORE=1 (--allow-empty-store)."
	switch {
	case fileID != "" && fileID == dbID:
		return fileID, nil
	case fileID != "" && dbID != "":
		return "", fmt.Errorf("%w: the database belongs to installation %s but %s has %s. Mount the database and data directory that were used together", ErrInstallMismatch, dbID, dataDir, fileID)
	case fileID != "":
		if !allowReset {
			return "", fmt.Errorf("%w: the database is empty, but %s belongs to installation %s that had one. The server is probably pointing at a new database volume (a different Compose project name or folder creates new volumes); the old data is still in the old volume. %s", ErrInstallMismatch, dataDir, fileID, override)
		}
		return fileID, st.SetInstallID(ctx, fileID)
	case dbID != "":
		if !allowReset {
			return "", fmt.Errorf("%w: the database belongs to installation %s, but %s is new. Starting would create a new device CA, and enrolled devices could no longer connect. Mount the old data directory. %s", ErrInstallMismatch, dbID, dataDir, override)
		}
		return dbID, writeInstallID(path, dbID)
	}
	// Neither has an ID: a fresh install, or a server from before install
	// IDs. An existing device CA with an empty store is the same trap as
	// above, so it is refused too.
	if _, err := os.Stat(filepath.Join(dataDir, "ca.crt")); err == nil && !allowReset {
		empty, err := isEmpty(ctx, st, tenantID)
		if err != nil {
			return "", err
		}
		if empty {
			return "", fmt.Errorf("%w: %s has a device CA from an earlier run, but the database has no devices or profiles. The server is probably pointing at a new database volume; the old data is still in the old volume. %s", ErrInstallMismatch, dataDir, override)
		}
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	if err := st.SetInstallID(ctx, id); err != nil {
		return "", err
	}
	// Another server node may have claimed the store at the same moment.
	if id, err = st.InstallID(ctx); err != nil {
		return "", err
	}
	return id, writeInstallID(path, id)
}

// isEmpty says whether the tenant has no devices and no profiles.
func isEmpty(ctx context.Context, st Store, tenantID string) (bool, error) {
	ds, err := st.ListDevices(ctx, tenantID)
	if err != nil {
		return false, err
	}
	ps, err := st.ListProfiles(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return len(ds) == 0 && len(ps) == 0, nil
}

func writeInstallID(path, id string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(id+"\n"), 0o600)
}
