package client

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveLoadPermissions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "credential.json")
	in := &Stored{APIURL: "https://api.pantechdynamics.com", Credential: "ptc_secret", CredentialID: "tuc_1", Domain: "pfargotunnel.com"}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("file mode %v, want 0600", fi.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Dir(path))
		if di.Mode().Perm() != 0o700 {
			t.Errorf("dir mode %v, want 0700", di.Mode().Perm())
		}
	}
	out, err := Load(path)
	if err != nil || out.Credential != "ptc_secret" || out.CredentialID != "tuc_1" {
		t.Fatalf("Load = %+v, %v", out, err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0o644)
		if _, err := Load(path); err == nil {
			t.Error("a world-readable credential file was accepted")
		}
	}
	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != ErrNotLoggedIn {
		t.Fatalf("after logout: %v", err)
	}
}
