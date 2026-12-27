package edgeauth

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func header(t *testing.T, edgeID, token string, ts int64, method, path, query string, body []byte) string {
	t.Helper()
	h, err := Header(edgeID, token, ts, method, path, query, body)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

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
	const login = "/public/v1/tunnel-edge/login"
	h := header(t, "pantech-tunnel-edge-1", tok1, now.Unix(), http.MethodPost, login, "", body)
	if !strings.Contains(h, ", v=2, ") {
		t.Fatalf("header %q does not carry the version", h)
	}
	if id, err := Verify(h, tokenFor, now.Add(10*time.Second), http.MethodPost, login, "", body); err != nil || id != "pantech-tunnel-edge-1" {
		t.Fatalf("Verify = %q, %v", id, err)
	}
	cases := map[string]struct {
		header              string
		at                  time.Time
		method, path, query string
		body                []byte
	}{
		"stale timestamp":   {h, now.Add(301 * time.Second), http.MethodPost, login, "", body},
		"future timestamp":  {h, now.Add(-301 * time.Second), http.MethodPost, login, "", body},
		"other body":        {h, now, http.MethodPost, login, "", []byte(`{"credential":"ptc_y"}`)},
		"other path":        {h, now, http.MethodPost, "/public/v1/tunnel-edge/report", "", body},
		"other method":      {h, now, http.MethodGet, login, "", body},
		"query added":       {h, now, http.MethodPost, login, "credential=ptc_y", body},
		"other edge's key":  {header(t, "pantech-tunnel-edge-1", tok2, now.Unix(), http.MethodPost, login, "", body), now, http.MethodPost, login, "", body},
		"unknown edge":      {header(t, "pantech-tunnel-edge-9", tok1, now.Unix(), http.MethodPost, login, "", body), now, http.MethodPost, login, "", body},
		"bearer token sent": {"Bearer pantech-tunnel-edge-1." + tok1, now, http.MethodPost, login, "", body},
		"tampered sig":      {strings.Replace(h, "sig=", "sig=0", 1), now, http.MethodPost, login, "", body},
		"duplicate field":   {h + ", ts=1", now, http.MethodPost, login, "", body},
		"no version":        {strings.Replace(h, " v=2,", "", 1), now, http.MethodPost, login, "", body},
		"version 1":         {strings.Replace(h, "v=2", "v=1", 1), now, http.MethodPost, login, "", body},
		"version 3":         {strings.Replace(h, "v=2", "v=3", 1), now, http.MethodPost, login, "", body},
	}
	for name, c := range cases {
		if _, err := Verify(c.header, tokenFor, c.at, c.method, c.path, c.query, c.body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The signature covers the query: a pair changed, added, removed or
// duplicated after signing is refused; the same pairs in another order are
// the same request and verify.
func TestSignatureCoversTheQuery(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	tok := strings.Repeat("a", 64)
	tokenFor := func(string) string { return tok }
	const path = "/public/v1/tunnel-edge/certificates"
	h := header(t, "e1", tok, now.Unix(), http.MethodGet, path, "b=2&a=1", nil)
	for _, ok := range []string{"b=2&a=1", "a=1&b=2"} {
		if _, err := Verify(h, tokenFor, now, http.MethodGet, path, ok, nil); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"a=1&b=3", "a=1&b=2&c=3", "a=1", "a=1&a=1&b=2", "", "a=%zz&b=2", "a=1;b=2"} {
		if _, err := Verify(h, tokenFor, now, http.MethodGet, path, bad, nil); err == nil {
			t.Errorf("tampered query %q accepted", bad)
		}
	}
}

func TestCanonicalQuery(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"":                        "",
		"b=2&a=1":                 "a=1&b=2",
		"a=2&a=1":                 "a=1&a=2",
		"q=a+b&r=a%20b":           "q=a%20b&r=a%20b",
		"k=%2F%3F%26%3D~._-":      "k=%2F%3F%26%3D~._-",
		"flag":                    "flag=",
		"%C3%A9t%C3%A9=caf%C3%A9": "%C3%A9t%C3%A9=caf%C3%A9",
	} {
		got, err := CanonicalQuery(raw)
		if err != nil || got != want {
			t.Errorf("CanonicalQuery(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"a=%zz", "a=1;b=2", "a=" + strings.Repeat("x", MaxQuery)} {
		if _, err := CanonicalQuery(raw); err == nil {
			t.Errorf("CanonicalQuery(%.20q) accepted", raw)
		}
	}
}

// edgeSignatureVector is HMAC-SHA256("token", "PantechEdge-v2\n1767225600\n
// GET\n/public/v1/tunnel-edge/certificates\na=1&b=x%20y\n" +
// hex(SHA-256(""))), computed independently of this code. The platform's
// verifier tests check the same vector, so signer and verifier agree.
const edgeSignatureVector = "73137b298c2ef7ae841aeef0ad783810c71d00d8bf2008712811165dc9991b19"

func TestSignatureVector(t *testing.T) {
	t.Parallel()
	query, err := CanonicalQuery("b=x+y&a=1")
	if err != nil {
		t.Fatal(err)
	}
	if got := Signature("token", 1767225600, "get", "/public/v1/tunnel-edge/certificates", query, nil); got != edgeSignatureVector {
		t.Fatalf("signature = %s", got)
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
	tokenFor := func(string) string { return strings.Repeat("a", 64) }
	if _, err := Verify(got, tokenFor, now, http.MethodGet, "/public/v1/tunnel-edge/certificates", "x=1", nil); err != nil {
		t.Fatalf("header %q: %v", got, err)
	}
	if _, err := Verify(got, tokenFor, now, http.MethodGet, "/public/v1/tunnel-edge/certificates", "x=2", nil); err == nil {
		t.Fatal("a changed query verifies")
	}
	bad, _ := http.NewRequest(http.MethodGet, "https://api.example/public/v1/tunnel-edge/certificates?x=%zz", nil)
	if err := Signer("e1", strings.Repeat("a", 64), nil)(bad, nil); err == nil {
		t.Fatal("a query that does not decode was signed")
	}
}
