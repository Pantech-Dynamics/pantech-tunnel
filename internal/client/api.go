package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/version"
)

// API is the client API with one credential.
type API struct {
	c *apiclient.Client
}

// NewAPI returns the client API at base, authenticated by credential
// (empty for enrolment).
func NewAPI(base *url.URL, credential string, transport http.RoundTripper) *API {
	return &API{c: apiclient.New(base, credential, version.UserAgent("pantech-tunnel"), transport)}
}

// Enroll exchanges a one-time code for a credential.
func (a *API) Enroll(ctx context.Context, code, device string) (apiwire.EnrollResponse, error) {
	var out apiwire.EnrollResponse
	none := ""
	_, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodPost, Path: apiwire.ClientEnrollPath, Bearer: &none,
		Body: apiwire.EnrollRequest{Code: NormalizeCode(code), DeviceName: device}}, &out)
	return out, err
}

// Me returns the credential's organization and the edges.
func (a *API) Me(ctx context.Context) (apiwire.Me, error) {
	var out apiwire.Me
	_, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodGet, Path: apiwire.ClientMePath}, &out)
	return out, err
}

// Tunnels lists every tunnel of the organization.
func (a *API) Tunnels(ctx context.Context) ([]apiwire.Tunnel, error) {
	var all []apiwire.Tunnel
	cursor := ""
	for range 50 {
		q := url.Values{"limit": {"100"}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		var page apiwire.TunnelList
		if _, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodGet, Path: apiwire.ClientTunnelsPath, Query: q}, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Data...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			break
		}
		cursor = *page.NextCursor
	}
	return all, nil
}

// CreateTunnel reserves a tunnel; an empty name asks for a random one.
func (a *API) CreateTunnel(ctx context.Context, name string) (apiwire.Tunnel, error) {
	var out apiwire.Tunnel
	h := http.Header{"Idempotency-Key": {newIdempotencyKey()}}
	_, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodPost, Path: apiwire.ClientTunnelsPath, Header: h,
		Body: apiwire.CreateTunnelRequest{Name: name}, Expect: []int{http.StatusCreated, http.StatusOK}}, &out)
	return out, err
}

// CreateCredentialWithAPIKey creates a tunnel credential with an API key
// on the public API, for `login --api-key`.
func CreateCredentialWithAPIKey(ctx context.Context, base *url.URL, apiKey, name string, transport http.RoundTripper) (string, error) {
	c := apiclient.New(base, apiKey, version.UserAgent("pantech-tunnel"), transport)
	var out apiwire.CreatedCredential
	h := http.Header{"Idempotency-Key": {newIdempotencyKey()}}
	if _, err := c.Do(ctx, apiclient.Request{Method: http.MethodPost, Path: apiwire.CredentialsPath, Header: h,
		Body: apiwire.CreateCredentialRequest{Name: name}, Expect: []int{http.StatusCreated}}, &out); err != nil {
		return "", err
	}
	if out.Secret == nil || !strings.HasPrefix(*out.Secret, "ptc_") {
		return "", &apiclient.Problem{Status: 502, Detail: "The Pantech API did not return a tunnel credential."}
	}
	return *out.Secret, nil
}

// NormalizeCode upper-cases an enrolment code and restores its dash.
func NormalizeCode(code string) string {
	c := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	if len(c) == 10 {
		return c[:5] + "-" + c[5:]
	}
	return c
}

func newIdempotencyKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
