package edgeauth

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestSignAndVerify(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	tok1 := DeriveToken("secret-secret-secret-secret-secret", "pantech-tunnel-edge-1")
	tok2 := DeriveToken("secret-secret-secret-secret-secret", "pantech-tunnel-edge-2")
	if len(tok1) != 64 || tok1 == tok2 {
		t.Fatalf("tokens %q %q", tok1, tok2)
	}
	tokens := map[string]string{"pantech-tunnel-edge-1": tok1, "pantech-tunnel-edge-2": tok2}
	tokenFor := func(id string) string { return tokens[id] }
	body := []byte(`{"credential":"ptc_x"}`)
	h := Header("pantech-tunnel-edge-1", tok1, now.Unix(), http.MethodPost, "/public/v1/tunnel-edge/login", body)
	if id, err := Verify(h, tokenFor, now.Add(10*time.Second), http.MethodPost, "/public/v1/tunnel-edge/login", body); err != nil || id != "pantech-tunnel-edge-1" {
		t.Fatalf("Verify = %q, %v", id, err)
	}
	cases := map[string]struct {
		header       string
		at           time.Time
		method, path string
		body         []byte
	}{
		"stale timestamp":   {h, now.Add(301 * time.Second), http.MethodPost, "/public/v1/tunnel-edge/login", body},
		"future timestamp":  {h, now.Add(-301 * time.Second), http.MethodPost, "/public/v1/tunnel-edge/login", body},
		"other body":        {h, now, http.MethodPost, "/public/v1/tunnel-edge/login", []byte(`{"credential":"ptc_y"}`)},
		"other path":        {h, now, http.MethodPost, "/public/v1/tunnel-edge/report", body},
		"other method":      {h, now, http.MethodGet, "/public/v1/tunnel-edge/login", body},
		"other edge's key":  {Header("pantech-tunnel-edge-1", tok2, now.Unix(), http.MethodPost, "/public/v1/tunnel-edge/login", body), now, http.MethodPost, "/public/v1/tunnel-edge/login", body},
		"unknown edge":      {Header("pantech-tunnel-edge-9", tok1, now.Unix(), http.MethodPost, "/public/v1/tunnel-edge/login", body), now, http.MethodPost, "/public/v1/tunnel-edge/login", body},
		"bearer token sent": {"Bearer pantech-tunnel-edge-1." + tok1, now, http.MethodPost, "/public/v1/tunnel-edge/login", body},
		"tampered sig":      {strings.Replace(h, "sig=", "sig=0", 1), now, http.MethodPost, "/public/v1/tunnel-edge/login", body},
		"duplicate field":   {h + ", ts=1", now, http.MethodPost, "/public/v1/tunnel-edge/login", body},
	}
	for name, c := range cases {
		if _, err := Verify(c.header, tokenFor, c.at, c.method, c.path, c.body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSignerSetsHeader(t *testing.T) {
	t.Parallel()
	r, _ := http.NewRequest(http.MethodGet, "https://api.example/public/v1/tunnel-edge/certificates?x=1", nil)
	now := time.Unix(1_800_000_000, 0)
	if err := Signer("e1", strings.Repeat("a", 64), func() time.Time { return now })(r, nil); err != nil {
		t.Fatal(err)
	}
	got := r.Header.Get("Authorization")
	if _, err := Verify(got, func(string) string { return strings.Repeat("a", 64) }, now, http.MethodGet, "/public/v1/tunnel-edge/certificates", nil); err != nil {
		t.Fatalf("header %q: %v", got, err)
	}
}
