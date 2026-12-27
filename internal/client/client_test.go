package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

func TestParseTarget(t *testing.T) {
	t.Parallel()
	good := map[string]string{"3000": "127.0.0.1:3000", ":8080": "127.0.0.1:8080", "localhost:5173": "127.0.0.1:5173", "192.168.1.5:80": "192.168.1.5:80", "[::1]:9000": "::1:9000"}
	for in, want := range good {
		h, p, err := ParseTarget(in)
		if err != nil || h+":"+itoa(p) != want {
			t.Errorf("ParseTarget(%q) = %s:%d, %v", in, h, p, err)
		}
	}
	for _, in := range []string{"", "0", "70000", "abc", "host:", "a b:80", "http://x:80"} {
		if _, _, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) accepted", in)
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestValidateTunnelName(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"myapp", "my-app-2", "abc"} {
		if err := ValidateTunnelName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"ab", "1app", "My-App", "app-", "a--b", "xn--abc", strings.Repeat("a", 41), "a.b"} {
		if err := ValidateTunnelName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNormalizeCode(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"7kq2m-xw4pa": "7KQ2M-XW4PA", " 7KQ2MXW4PA ": "7KQ2M-XW4PA", "7kq2m xw4pa": "7KQ2M-XW4PA"} {
		if got := NormalizeCode(in); got != want {
			t.Errorf("NormalizeCode(%q) = %q", in, got)
		}
	}
}

func TestLoginFailureClassification(t *testing.T) {
	t.Parallel()
	refused := loginFailure(errors.New("login to the server failed: This tunnel credential was revoked.. With loginFailExit enabled, no additional retries will be attempted"))
	if refused != "This tunnel credential was revoked." || isNetworkError(refused) {
		t.Fatalf("refusal %q", refused)
	}
	network := loginFailure(errors.New("login to the server failed: dial tcp 1.2.3.4:7000: connect: connection refused. With loginFailExit enabled, no additional retries will be attempted"))
	if !isNetworkError(network) {
		t.Fatalf("network %q", network)
	}
	if shortNetError("tls: failed to verify certificate: x509: certificate signed by unknown authority") != "the edge's certificate could not be verified" {
		t.Fatal("certificate failures must say so")
	}
}

func TestParseHTTPArgs(t *testing.T) {
	t.Parallel()
	o, err := parseHTTPArgs([]string{"3000", "--name", "myapp", "--host-header", "preserve"})
	if err != nil || o.target != "3000" || o.name != "myapp" || o.hostHeader != "preserve" {
		t.Fatalf("%+v %v", o, err)
	}
	o, err = parseHTTPArgs([]string{"--name", "myapp", "localhost:8080"})
	if err != nil || o.target != "localhost:8080" {
		t.Fatalf("%+v %v", o, err)
	}
	for _, bad := range [][]string{{}, {"3000", "4000"}, {"3000", "--host-header", "other"}, {"3000", "--name", "Bad"}} {
		if _, err := parseHTTPArgs(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

// apiStub answers enrol, the API key credential create and /me.
func apiStub(t *testing.T) *httptest.Server {
	t.Helper()
	me := apiwire.Me{CredentialID: "tuc_9", CredentialName: "laptop", OrganizationID: "org_1", OrganizationName: "Ada Ltd", Domain: "pfargotunnel.com",
		Edges: []apiwire.Edge{{ID: "pantech-tunnel-edge-1", Address: "edge-1.pfargotunnel.com:7000"}}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case apiwire.ClientEnrollPath:
			var req apiwire.EnrollRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if auth != "" || req.Code != "7KQ2M-XW4PA" || req.DeviceName != "laptop" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"status":401,"code":"TUNNEL_CREDENTIAL_INVALID","detail":"Wrong code."}`))
				return
			}
			_ = json.NewEncoder(w).Encode(apiwire.EnrollResponse{Me: me, Credential: "ptc_enrolled_secret"})
		case apiwire.CredentialsPath:
			if auth != "Bearer pk_test_key" || r.Header.Get("Idempotency-Key") == "" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"status":401,"code":"UNAUTHENTICATED","detail":"Bad key."}`))
				return
			}
			secret := "ptc_from_api_key"
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(apiwire.CreatedCredential{ID: "tuc_9", Name: "laptop", Status: "active", Secret: &secret})
		case apiwire.ClientMePath:
			if auth != "Bearer ptc_from_api_key" && auth != "Bearer ptc_enrolled_secret" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"status":401,"code":"TUNNEL_CREDENTIAL_INVALID","detail":"No."}`))
				return
			}
			_ = json.NewEncoder(w).Encode(me)
		default:
			w.WriteHeader(404)
		}
	}))
}

func testEnv(out, errOut *bytes.Buffer, getenv map[string]string) Env {
	return Env{Stdout: out, Stderr: errOut, Stdin: strings.NewReader(""), Getenv: func(k string) string { return getenv[k] },
		Hostname: func() (string, error) { return "laptop", nil }, Executable: func() (string, error) { return "/usr/local/bin/pantech-tunnel", nil }}
}

func TestLoginFlows(t *testing.T) {
	t.Parallel()
	srv := apiStub(t)
	defer srv.Close()
	dir := t.TempDir()
	cases := []struct {
		name   string
		args   []string
		env    map[string]string
		secret string
	}{
		{"code", []string{"login", "--code", "7kq2m-xw4pa"}, nil, "ptc_enrolled_secret"},
		{"api key", []string{"login", "--api-key"}, map[string]string{"PANTECH_API_KEY": "pk_test_key"}, "ptc_from_api_key"},
	}
	for _, c := range cases {
		credFile := filepath.Join(dir, c.name, "credential.json")
		var out, errOut bytes.Buffer
		code := Main(context.Background(), append([]string{"--api", srv.URL, "--credential-file", credFile}, c.args...), testEnv(&out, &errOut, c.env))
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", c.name, code, errOut.String())
		}
		if strings.Contains(out.String()+errOut.String(), c.secret) || strings.Contains(out.String(), "pk_test_key") {
			t.Fatalf("%s: a secret was printed", c.name)
		}
		stored, err := Load(credFile)
		if err != nil || stored.Credential != c.secret || stored.OrganizationName != "Ada Ltd" || stored.APIURL != srv.URL {
			t.Fatalf("%s: stored %+v %v", c.name, stored, err)
		}
	}
	// Exactly one login method.
	var out, errOut bytes.Buffer
	if code := Main(context.Background(), []string{"--api", srv.URL, "login", "--code", "x", "--api-key"}, testEnv(&out, &errOut, nil)); code != 2 {
		t.Fatalf("two methods: exit %d", code)
	}
	// A plain-http API that is not loopback is refused before any credential is sent.
	if code := Main(context.Background(), []string{"--api", "http://api.example.com", "--credential-file", filepath.Join(dir, "x.json"), "login", "--credential", "ptc_x"}, testEnv(&out, &errOut, nil)); code != 1 {
		t.Fatalf("plain http API: exit %d", code)
	}
	_ = io.Discard
}

// A console credential is read from stdin with --credential -, so it never
// sits in argv; given inline it still works, with a warning.
func TestLoginCredentialFromStdin(t *testing.T) {
	t.Parallel()
	srv := apiStub(t)
	defer srv.Close()
	dir := t.TempDir()
	var out, errOut bytes.Buffer
	env := testEnv(&out, &errOut, nil)
	env.Stdin = strings.NewReader("ptc_enrolled_secret\n")
	credFile := filepath.Join(dir, "stdin", "credential.json")
	if code := Main(context.Background(), []string{"--api", srv.URL, "--credential-file", credFile, "login", "--credential", "-"}, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if stored, err := Load(credFile); err != nil || stored.Credential != "ptc_enrolled_secret" {
		t.Fatalf("stored %v %v", stored, err)
	}
	if strings.Contains(out.String()+errOut.String(), "ptc_enrolled_secret") || strings.Contains(errOut.String(), "Warning") {
		t.Fatalf("output %q %q", out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	inline := filepath.Join(dir, "inline", "credential.json")
	if code := Main(context.Background(), []string{"--api", srv.URL, "--credential-file", inline, "login", "--credential", "ptc_enrolled_secret"}, testEnv(&out, &errOut, nil)); code != 0 {
		t.Fatalf("inline exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "shell history") || strings.Contains(out.String()+errOut.String(), "ptc_enrolled_secret") {
		t.Fatalf("inline output %q %q", out.String(), errOut.String())
	}
}

func TestCommandsNeedLogin(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	code := Main(context.Background(), []string{"--credential-file", filepath.Join(t.TempDir(), "none.json"), "list"}, testEnv(&out, &errOut, nil))
	if code != 1 || !strings.Contains(errOut.String(), "pantech-tunnel login") {
		t.Fatalf("exit %d: %q", code, errOut.String())
	}
}
