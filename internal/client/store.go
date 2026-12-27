package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Stored is what `login` keeps on disk. The credential is a secret: the
// file is readable only by its owner, and it is never printed.
type Stored struct {
	APIURL           string `json:"api_url"`
	Credential       string `json:"credential"`
	CredentialID     string `json:"credential_id"`
	OrganizationID   string `json:"organization_id"`
	OrganizationName string `json:"organization_name"`
	Domain           string `json:"domain"`
	// DefaultTunnel is the name `http` uses when given none.
	DefaultTunnel string `json:"default_tunnel,omitempty"`
}

// ErrNotLoggedIn means there is no stored credential.
var ErrNotLoggedIn = errors.New("not logged in: run pantech-tunnel login first")

// DefaultCredentialPath is ~/.config/pantech-tunnel/credential.json, or
// %AppData%\pantech-tunnel\credential.json on Windows.
func DefaultCredentialPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("finding the configuration folder: %w", err)
	}
	if runtime.GOOS == "darwin" {
		// Keep the same place on every Unix, as the docs say.
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, ".config")
		}
	}
	return filepath.Join(dir, "pantech-tunnel", "credential.json"), nil
}

// Load reads the stored credential.
func Load(path string) (*Stored, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotLoggedIn
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s can be read by other users; run: chmod 600 %s", path, path)
		}
	}
	var s Stored
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s is not a pantech-tunnel credential file: %w", path, err)
	}
	if !strings.HasPrefix(s.Credential, "ptc_") {
		return nil, ErrNotLoggedIn
	}
	return &s, nil
}

// Save writes the credential with mode 0600 in a 0700 folder, replacing
// the file in one step.
func Save(path string, s *Stored) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".credential-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Remove deletes the stored credential (logout).
func Remove(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
