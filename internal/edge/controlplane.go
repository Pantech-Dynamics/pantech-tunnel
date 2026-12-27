package edge

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/edgeauth"
	"github.com/pantech-dynamics/pantech-tunnel/internal/version"
)

// callTimeout bounds every call a client's login or tunnel waits on.
const callTimeout = 10 * time.Second

// ControlPlane is the edge API as the edge uses it.
type ControlPlane interface {
	Login(ctx context.Context, req apiwire.LoginRequest) (apiwire.LoginResponse, error)
	Authorize(ctx context.Context, req apiwire.AuthorizeProxyRequest) (apiwire.AuthorizeProxyResponse, error)
	Report(ctx context.Context, req apiwire.ReportRequest) (apiwire.ReportResponse, error)
	// Certificates returns changed=false for an unchanged document.
	Certificates(ctx context.Context, etag string) (doc apiwire.CertificatesResponse, changed bool, err error)
}

// apiControlPlane calls the Pantech API with the edge's token.
type apiControlPlane struct {
	c *apiclient.Client
}

// NewControlPlane returns the edge API client; every request is signed
// with the edge token (internal/edgeauth), which itself is never sent. transport may be nil (the
// default, which verifies the API's certificate).
func NewControlPlane(base *url.URL, edgeID, token string, transport http.RoundTripper) ControlPlane {
	c := apiclient.New(base, "", version.UserAgent("pantech-tunnel-edge"), transport)
	c.Sign = edgeauth.Signer(edgeID, token, nil)
	return &apiControlPlane{c: c}
}

func (a *apiControlPlane) Login(ctx context.Context, req apiwire.LoginRequest) (apiwire.LoginResponse, error) {
	var out apiwire.LoginResponse
	_, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodPost, Path: apiwire.EdgeLoginPath, Body: req, Timeout: callTimeout}, &out)
	return out, err
}

func (a *apiControlPlane) Authorize(ctx context.Context, req apiwire.AuthorizeProxyRequest) (apiwire.AuthorizeProxyResponse, error) {
	var out apiwire.AuthorizeProxyResponse
	_, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodPost, Path: apiwire.EdgeAuthorizePath, Body: req, Timeout: callTimeout}, &out)
	return out, err
}

func (a *apiControlPlane) Report(ctx context.Context, req apiwire.ReportRequest) (apiwire.ReportResponse, error) {
	var out apiwire.ReportResponse
	_, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodPost, Path: apiwire.EdgeReportPath, Body: req, Timeout: 30 * time.Second}, &out)
	return out, err
}

func (a *apiControlPlane) Certificates(ctx context.Context, etag string) (apiwire.CertificatesResponse, bool, error) {
	var out apiwire.CertificatesResponse
	h := http.Header{}
	if etag != "" {
		h.Set("If-None-Match", etag)
	}
	resp, err := a.c.Do(ctx, apiclient.Request{Method: http.MethodGet, Path: apiwire.EdgeCertificatesPath, Header: h,
		Expect: []int{http.StatusOK, http.StatusNotModified}, Timeout: 30 * time.Second}, &out)
	if err != nil {
		return out, false, err
	}
	if resp.Status == http.StatusNotModified {
		return out, false, nil
	}
	if out.ETag == "" {
		out.ETag = resp.Header.Get("ETag")
	}
	if len(out.Certificates) == 0 {
		return out, false, errors.New("the API sent no certificates")
	}
	return out, true, nil
}

// refusalReason is the sentence a refused client is shown. Only the API's
// problem detail, a customer-safe sentence by contract, is passed on;
// anything else (the API unreachable) becomes a generic sentence so no
// internal detail reaches a client.
func refusalReason(err error) string {
	if p, ok := apiclient.AsProblem(err); ok && p.Status < 500 && p.Detail != "" {
		return p.Detail
	}
	return "Pantech Tunnel could not check this request right now. The client will retry."
}
