// Package apiclient is the small JSON client both programs use to call the
// Pantech API: strict base URLs, bounded timeouts, and problem documents
// turned into errors that carry the API's code and customer-safe detail.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// maxResponseBytes bounds every answer read from the API.
const maxResponseBytes = 8 << 20

// FieldError is one entry of a problem's errors array.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Problem is an RFC 9457 problem document from the API.
type Problem struct {
	Status    int          `json:"status"`
	Code      string       `json:"code"`
	Title     string       `json:"title"`
	Detail    string       `json:"detail"`
	RequestID string       `json:"request_id"`
	Errors    []FieldError `json:"errors"`
}

func (p *Problem) Error() string {
	msg := p.Detail
	if msg == "" {
		msg = p.Title
	}
	if msg == "" {
		msg = http.StatusText(p.Status)
	}
	if p.Code != "" {
		return fmt.Sprintf("%s (%s)", msg, p.Code)
	}
	return msg
}

// AsProblem returns the problem inside err, if any.
func AsProblem(err error) (*Problem, bool) {
	var p *Problem
	if errors.As(err, &p) {
		return p, true
	}
	return nil, false
}

// ValidateBaseURL accepts an https URL, or http only to a loopback address
// (local development and tests), with no path, query or credentials.
func ValidateBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("API address %q is not a URL like https://api.pantechdynamics.com", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("API address %q must be a scheme and host only", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !IsLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("API address %q must use https", raw)
		}
	default:
		return nil, fmt.Errorf("API address %q must use https", raw)
	}
	u.Path = ""
	return u, nil
}

// IsLoopbackHost reports whether host is localhost or a loopback IP.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Client calls one Pantech API with one bearer credential.
type Client struct {
	BaseURL   *url.URL
	HTTP      *http.Client
	Bearer    string
	UserAgent string
	// Sign, when set, authenticates each request instead of a bearer: it
	// sees the request with its headers and the exact body bytes sent.
	Sign func(r *http.Request, body []byte) error
}

// New returns a client with a 30 s timeout that never follows redirects:
// a credential must only ever reach the address it was configured for.
func New(base *url.URL, bearer, userAgent string, transport http.RoundTripper) *Client {
	return &Client{
		BaseURL: base,
		HTTP: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Bearer:    bearer,
		UserAgent: userAgent,
	}
}

// Request is one call.
type Request struct {
	Method  string
	Path    string
	Query   url.Values
	Header  http.Header
	Body    any
	Bearer  *string // overrides the client's bearer; "" sends none
	Expect  []int   // statuses that are not errors; default 200 and 201
	Timeout time.Duration
}

// Response is what came back for an expected status.
type Response struct {
	Status int
	Header http.Header
}

// Do sends req and decodes a JSON answer into out (when out is non-nil and
// the status has a body). A status outside Expect is returned as a
// *Problem; a network failure as a plain error.
func (c *Client) Do(ctx context.Context, req Request, out any) (*Response, error) {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	u := *c.BaseURL
	u.Path = req.Path
	u.RawQuery = req.Query.Encode()
	var body io.Reader
	var raw []byte
	if req.Body != nil {
		buf, err := json.Marshal(req.Body)
		if err != nil {
			return nil, err
		}
		raw = buf
		body = bytes.NewReader(buf)
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, v := range req.Header {
		httpReq.Header[k] = v
	}
	if req.Body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	httpReq.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		httpReq.Header.Set("User-Agent", c.UserAgent)
	}
	bearer := c.Bearer
	if req.Bearer != nil {
		bearer = *req.Bearer
	}
	if bearer != "" {
		httpReq.Header.Set("Authorization", "Bearer "+bearer)
	}
	if c.Sign != nil {
		if err := c.Sign(httpReq, raw); err != nil {
			return nil, err
		}
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("could not reach the Pantech API at %s: %w", c.BaseURL.Host, unwrapURLError(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("reading the Pantech API's answer: %w", err)
	}
	expect := req.Expect
	if len(expect) == 0 {
		expect = []int{http.StatusOK, http.StatusCreated}
	}
	for _, s := range expect {
		if resp.StatusCode != s {
			continue
		}
		if out != nil && len(bytes.TrimSpace(data)) > 0 && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
			if err := json.Unmarshal(data, out); err != nil {
				return nil, fmt.Errorf("the Pantech API sent an answer this program does not understand: %w", err)
			}
		}
		return &Response{Status: resp.StatusCode, Header: resp.Header}, nil
	}
	p := &Problem{Status: resp.StatusCode}
	if err := json.Unmarshal(data, p); err != nil || p.Code == "" {
		p = &Problem{Status: resp.StatusCode, Title: http.StatusText(resp.StatusCode)}
	}
	p.Status = resp.StatusCode
	return &Response{Status: resp.StatusCode, Header: resp.Header}, p
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
