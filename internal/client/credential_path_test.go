package client

import (
	"os/user"
	"path/filepath"
	"testing"
)

// A system service runs as --user, so under sudo its credential is that
// account's, not root's.
func TestCredentialPathFor(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Skip("no current user on this system")
	}
	got, err := credentialPathFor(me.Username)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(me.HomeDir, ".config", "pantech-tunnel", "credential.json"); got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
	if _, err := credentialPathFor("no-such-account-pantech-tunnel"); err == nil {
		t.Fatal("an unknown account has a path")
	}
}
