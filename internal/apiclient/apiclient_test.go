package apiclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestValidateBaseURL(t *testing.T) {
	t.Parallel()
	good := []string{"https://api.pantechdynamics.com", "https://api.pantechdynamics.com/", "http://127.0.0.1:8080", "http://localhost:9", "http://[::1]:80"}
	for _, raw := range good {
		if _, err := ValidateBaseURL(raw); err != nil {
			t.Errorf("ValidateBaseURL(%q) = %v, want ok", raw, err)
		}
	}
	bad := []string{"", "api.pantechdynamics.com", "http://api.pantechdynamics.com", "ftp://x", "https://u:p@api.pantechdynamics.com", "https://api.pantechdynamics.com/v1", "https://api.pantechdynamics.com?x=1", "http://10.0.0.1"}
	for _, raw := range bad {
		if _, err := ValidateBaseURL(raw); err == nil {
			t.Errorf("ValidateBaseURL(%q) accepted, want error", raw)
		}
	}
}

func TestDoDecodesAndReturnsProblems(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer ptc_x" {
			t.Errorf("Authorization = %q", got)
		}
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"myapp"}`))
		case "/redirect":
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"status":409,"code":"TUNNEL_NAME_TAKEN","title":"Taken","detail":"That name is taken.","request_id":"req_1"}`))
		}
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	c := New(base, "ptc_x", "test/1", nil)
	var out struct{ Name string }
	if _, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/ok"}, &out); err != nil || out.Name != "myapp" {
		t.Fatalf("ok: %v %+v", err, out)
	}
	_, err := c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/taken"}, nil)
	p, ok := AsProblem(err)
	if !ok || p.Code != "TUNNEL_NAME_TAKEN" || p.Status != 409 || p.Error() != "That name is taken. (TUNNEL_NAME_TAKEN)" {
		t.Fatalf("problem = %#v, %v", p, err)
	}
	// A redirect is never followed: the credential stays with the API.
	_, err = c.Do(context.Background(), Request{Method: http.MethodGet, Path: "/redirect"}, nil)
	if p, ok := AsProblem(err); !ok || p.Status != http.StatusFound {
		t.Fatalf("redirect: %v", err)
	}
}
