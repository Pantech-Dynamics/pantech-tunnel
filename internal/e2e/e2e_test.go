// Package e2e runs the edge and the client together on loopback against a
// fake Pantech API, and proves the tunnel end to end.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/client"
	"github.com/pantech-dynamics/pantech-tunnel/internal/edge"
	"github.com/pantech-dynamics/pantech-tunnel/internal/edgeauth"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

// echoServer is the customer's local service: HTTP that echoes, a large
// response, and a WebSocket-style upgrade that echoes bytes.
func echoServer(t *testing.T) *httptest.Server {
	t.Helper()
	big := bytes.Repeat([]byte("x"), 200_000)
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			_, _ = w.Write(big)
		case "/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "upgrade required", http.StatusUpgradeRequired)
				return
			}
			sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
			_ = brw.Flush()
			buf := make([]byte, 4096)
			for {
				n, err := brw.Read(buf)
				if n > 0 {
					_, _ = conn.Write(bytes.ToUpper(buf[:n]))
				}
				if err != nil {
					return
				}
			}
		default:
			body, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "method=%s path=%s host=%s xff=%s xfh=%s xfp=%s skip=%q cookie=%q body=%s",
				r.Method, r.URL.Path, r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Host"),
				r.Header.Get("X-Forwarded-Proto"), r.Header.Get("Pantech-Skip-Warning"), r.Header.Get("Cookie"), body)
		}
	}))
}

type edgeHarness struct {
	settings edge.Settings
	token    string
	cancel   context.CancelFunc
	done     chan struct{}
	e        *edge.Edge
}

func startEdge(t *testing.T, s edge.Settings, token string) *edgeHarness {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if os.Getenv("E2E_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	e, err := edge.New(edge.Options{Settings: s, Token: token, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &edgeHarness{settings: s, token: token, cancel: cancel, done: make(chan struct{}), e: e}
	go func() {
		if err := e.Run(ctx); err != nil {
			t.Errorf("edge: %v", err)
		}
		close(h.done)
	}()
	eventually(t, 15*time.Second, "edge to be ready", func() bool {
		resp, err := http.Get("http://" + s.AdminAddr + "/health/ready")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == 200
	})
	return h
}

func (h *edgeHarness) stop(t *testing.T) {
	t.Helper()
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(45 * time.Second):
		t.Fatal("edge did not stop")
	}
}

// visitor talks to the edge's HTTPS front as a browser would: by name,
// verifying the certificate.
func visitor(pki testPKI, frontAddr string) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pki.pool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, frontAddr)
			},
			ForceAttemptHTTP2: true,
		},
	}
}

func get(t *testing.T, c *http.Client, rawURL string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestTunnelEndToEnd(t *testing.T) {
	pki := newPKI(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	const edgeID = "pantech-tunnel-edge-test"
	token := edgeauth.DeriveToken("test-secret-test-secret-test-secret", edgeID)
	otherToken := edgeauth.DeriveToken("test-secret-test-secret-test-secret", "pantech-tunnel-edge-other")
	api := newFakeAPI(t, pki, map[string]string{edgeID: token, "pantech-tunnel-edge-other": otherToken})
	apiSrv := httptest.NewServer(api)
	defer apiSrv.Close()

	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := edge.DefaultSettings()
	s.EdgeID = edgeID
	s.APIURL = apiSrv.URL
	s.TokenFile = tokenFile
	s.Domain = "pfargotunnel.test"
	s.HTTPSAddr = freePort(t)
	s.HTTPAddr = freePort(t)
	s.TunnelAddr = freePort(t)
	s.AdminAddr = freePort(t)
	s.InternalTunnelAddr = freePort(t)
	s.InternalVhostAddr = freePort(t)
	s.StateDir = filepath.Join(dir, "state")
	s.ReportSeconds = 1
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	_, tunnelPort, _ := net.SplitHostPort(s.TunnelAddr)
	api.edgeAddrs = edgeAddrs{{ID: edgeID, Address: "localhost:" + tunnelPort}}.toWire()

	eh := startEdge(t, s, token)
	defer func() { eh.stop(t) }()

	local := echoServer(t)
	defer local.Close()
	localPort := strings.TrimPrefix(local.URL, "http://127.0.0.1:")

	credFile := filepath.Join(dir, "cred", "credential.json")
	env := client.Env{Stdout: io.Discard, Stderr: io.Discard, Stdin: strings.NewReader(""), Getenv: func(string) string { return "" },
		Hostname: func() (string, error) { return "laptop", nil }, Executable: os.Executable}
	global := []string{"--api", apiSrv.URL, "--credential-file", credFile, "--edge-ca-file", caFile}

	// login with a credential: verified against the API, stored 0600.
	var loginOut syncBuffer
	env.Stdout = &loginOut
	if code := client.Main(context.Background(), append(global, "login", "--credential", goodCredential), env); code != 0 {
		t.Fatalf("login exit %d: %s", code, loginOut.String())
	}
	if strings.Contains(loginOut.String(), goodCredential) {
		t.Fatal("login printed the credential")
	}

	// http: reserves "myapp" and connects.
	var out, errOut syncBuffer
	runEnv := env
	runEnv.Stdout, runEnv.Stderr = &out, &errOut
	clientCtx, stopClient := context.WithCancel(context.Background())
	clientDone := make(chan int, 1)
	go func() {
		clientDone <- client.Main(clientCtx, append(global, "http", localPort, "--name", "myapp"), runEnv)
	}()
	defer func() {
		stopClient()
		select {
		case <-clientDone:
		case <-time.After(15 * time.Second):
			t.Error("client did not stop")
		}
	}()
	eventually(t, 20*time.Second, "the client to be online", func() bool { return strings.Contains(out.String(), "online") })
	if !strings.Contains(out.String(), "Forwarding  https://myapp.pfargotunnel.test  ->  http://localhost:"+localPort) {
		t.Errorf("banner missing:\n%s", out.String())
	}

	front := visitor(pki, eh.e.HTTPSAddr)
	tunnelURL := "https://myapp.pfargotunnel.test"
	apiHeader := http.Header{"Accept": {"application/json"}, "X-Forwarded-For": {"6.6.6.6"}, "X-Forwarded-Host": {"evil.example"}}

	t.Run("http through the tunnel, forwarded headers not spoofable", func(t *testing.T) {
		var body string
		eventually(t, 10*time.Second, "the route", func() bool {
			resp, b := get(t, front, tunnelURL+"/hello", apiHeader)
			body = b
			return resp.StatusCode == 200
		})
		for _, want := range []string{"method=GET", "path=/hello", "host=localhost:" + localPort, "xff=127.0.0.1,", "xfh=myapp.pfargotunnel.test", "xfp=https"} {
			if !strings.Contains(body, want) {
				t.Errorf("echo %q lacks %q", body, want)
			}
		}
		if strings.Contains(body, "6.6.6.6") || strings.Contains(body, "evil.example") {
			t.Errorf("visitor-supplied forwarding headers reached the service: %q", body)
		}
		resp, _ := get(t, front, tunnelURL+"/hello", apiHeader)
		if resp.Header.Get("Strict-Transport-Security") == "" {
			t.Error("no HSTS on a tunnel host name")
		}
	})

	t.Run("unknown host gets the offline page", func(t *testing.T) {
		resp, body := get(t, front, "https://nobody.pfargotunnel.test/", nil)
		if resp.StatusCode != 404 || !strings.Contains(body, "This tunnel is offline") {
			t.Fatalf("status %d body %q", resp.StatusCode, body)
		}
		for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"} {
			if resp.Header.Get(h) == "" {
				t.Errorf("offline page lacks %s", h)
			}
		}
		// A host the edge has no certificate for: refused in the handshake.
		c := &tls.Config{RootCAs: pki.pool, ServerName: "evil.example", MinVersion: tls.VersionTLS12}
		if conn, err := tls.Dial("tcp", eh.e.HTTPSAddr, c); err == nil {
			conn.Close()
			t.Error("handshake for a name without a certificate succeeded")
		}
	})

	t.Run("websocket through the tunnel", func(t *testing.T) {
		conn, err := tls.Dial("tcp", eh.e.HTTPSAddr, &tls.Config{RootCAs: pki.pool, ServerName: "myapp.pfargotunnel.test", NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: myapp.pfargotunnel.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 101 {
			t.Fatalf("upgrade: %v %v", resp, err)
		}
		if _, err := conn.Write([]byte("hello websocket")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len("HELLO WEBSOCKET"))
		if _, err := io.ReadFull(br, got); err != nil || string(got) != "HELLO WEBSOCKET" {
			t.Fatalf("echo %q %v", got, err)
		}
	})

	t.Run("interstitial for browsers only", func(t *testing.T) {
		nav := http.Header{"Accept": {"text/html,application/xhtml+xml"}, "Sec-Fetch-Mode": {"navigate"}}
		resp, body := get(t, front, tunnelURL+"/page?x=1", nav)
		if resp.StatusCode != 200 || !strings.Contains(body, "You are about to visit a site served through Pantech Tunnel") {
			t.Fatalf("no interstitial: %d %q", resp.StatusCode, body)
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Error("interstitial lacks its security headers")
		}
		skip := http.Header{"Accept": {"text/html"}, "Pantech-Skip-Warning": {"1"}}
		_, body = get(t, front, tunnelURL+"/page", skip)
		if !strings.Contains(body, "path=/page") || strings.Contains(body, `skip="1"`) {
			t.Errorf("skip header: %q", body)
		}
		// Continue: a post from another site is refused.
		form := url.Values{"to": {"/page?x=1"}}
		post := func(origin string) *http.Response {
			req, _ := http.NewRequest(http.MethodPost, tunnelURL+"/.well-known/pantech-tunnel/continue", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			resp, err := front.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp
		}
		if r := post("https://evil.example"); r.StatusCode != 403 {
			t.Errorf("cross-site continue: %d", r.StatusCode)
		}
		r := post(tunnelURL)
		if r.StatusCode != 303 || r.Header.Get("Location") != "/page?x=1" {
			t.Fatalf("continue: %d %q", r.StatusCode, r.Header.Get("Location"))
		}
		var cookie *http.Cookie
		for _, c := range r.Cookies() {
			if c.Name == "__Host-pantech_tunnel_ok" {
				cookie = c
			}
		}
		if cookie == nil || !cookie.Secure || !cookie.HttpOnly {
			t.Fatalf("cookie %+v", cookie)
		}
		withCookie := nav.Clone()
		withCookie.Set("Cookie", "__Host-pantech_tunnel_ok=1; app=keep")
		_, body = get(t, front, tunnelURL+"/page", withCookie)
		if !strings.Contains(body, "path=/page") || strings.Contains(body, "pantech_tunnel_ok") || !strings.Contains(body, "app=keep") {
			t.Errorf("after continue: %q", body)
		}
		// An open redirect through "to" is not possible.
		form = url.Values{"to": {"//evil.example/x"}}
		if r := post(tunnelURL); r.Header.Get("Location") != "/" {
			t.Errorf("open redirect: %q", r.Header.Get("Location"))
		}
	})

	t.Run("oversized request headers are refused", func(t *testing.T) {
		h := http.Header{"X-Big": {strings.Repeat("a", 100<<10)}}
		req, _ := http.NewRequest(http.MethodGet, tunnelURL+"/hello", nil)
		req.Header = h
		h1 := visitor(pki, eh.e.HTTPSAddr)
		h1.Transport.(*http.Transport).ForceAttemptHTTP2 = false
		h1.Transport.(*http.Transport).TLSClientConfig.NextProtos = []string{"http/1.1"}
		resp, err := h1.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
				t.Fatalf("status %d", resp.StatusCode)
			}
		}
	})

	t.Run("usage is reported with the bytes carried", func(t *testing.T) {
		before, _, _ := api.usageFor("tun_myapp")
		_ = before
		resp, body := get(t, front, tunnelURL+"/big", apiHeader)
		if resp.StatusCode != 200 || len(body) != 200_000 {
			t.Fatalf("big: %d %d", resp.StatusCode, len(body))
		}
		eventually(t, 10*time.Second, "usage in a report", func() bool {
			_, out, reqs := api.usageFor("tun_myapp")
			return out >= 200_000 && reqs >= 3
		})
		sessions := api.lastSessions()
		if len(sessions) != 1 || sessions[0].TunnelID != "tun_myapp" || sessions[0].CredentialID != "tuc_1" || sessions[0].ClientAddress != "127.0.0.1" {
			t.Errorf("sessions %+v", sessions)
		}
	})

	t.Run("reconnects after the edge restarts", func(t *testing.T) {
		eh.stop(t)
		eh = startEdge(t, s, token)
		front = visitor(pki, eh.e.HTTPSAddr)
		eventually(t, 40*time.Second, "serving again after the restart", func() bool {
			resp, err := front.Get(tunnelURL + "/again")
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 200
		})
	})

	t.Run("the client refuses an edge whose certificate it cannot verify", func(t *testing.T) {
		api.tunnelFor("certcheck")
		var cOut syncBuffer
		cEnv := env
		cEnv.Stdout, cEnv.Stderr = &cOut, io.Discard
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			client.Main(ctx, []string{"--api", apiSrv.URL, "--credential-file", credFile, "http", localPort, "--name", "certcheck"}, cEnv)
			close(done)
		}()
		eventually(t, 10*time.Second, "the certificate refusal", func() bool {
			return strings.Contains(cOut.String(), "the edge's certificate could not be verified")
		})
		cancel()
		<-done
		if strings.Contains(cOut.String(), "online") {
			t.Fatal("connected to an edge it could not verify")
		}
	})

	t.Run("takedown stops serving within a report", func(t *testing.T) {
		api.setTakenDown("myapp", true)
		start := time.Now()
		eventually(t, 5*time.Second, "the tunnel to stop being served", func() bool {
			resp, err := front.Get(tunnelURL + "/after-takedown")
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 404
		})
		if took := time.Since(start); took > 3*time.Second {
			t.Errorf("takedown took %s with a 1 s report interval", took)
		}
		eventually(t, 15*time.Second, "the client to show the refusal", func() bool {
			return strings.Contains(out.String(), "This tunnel was taken down by Pantech.")
		})
	})

	t.Run("a revoked credential is refused at the edge with the API's reason", func(t *testing.T) {
		badFile := filepath.Join(dir, "bad", "credential.json")
		if err := client.Save(badFile, &client.Stored{APIURL: apiSrv.URL, Credential: revokedCredential, CredentialID: "tuc_2", OrganizationID: orgID}); err != nil {
			t.Fatal(err)
		}
		api.setTakenDown("other", false)
		api.tunnelFor("other")
		var bOut, bErr syncBuffer
		bEnv := env
		bEnv.Stdout, bEnv.Stderr = &bOut, &bErr
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code := client.Main(ctx, []string{"--api", apiSrv.URL, "--credential-file", badFile, "--edge-ca-file", caFile, "http", localPort, "--name", "other"}, bEnv)
		if code != 1 || !strings.Contains(bErr.String(), "This tunnel credential was revoked") {
			t.Fatalf("exit %d, stderr %q, stdout %q", code, bErr.String(), bOut.String())
		}
	})

	t.Run("the tunnel port refuses clients without TLS", func(t *testing.T) {
		conn, err := net.Dial("tcp", eh.e.TunnelAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		if n > 0 && strings.Contains(string(buf[:n]), "HTTP/1.1 200") {
			t.Fatalf("plain text answered: %q", buf[:n])
		}
	})

	if n := api.unauthenticated.Load(); n != 0 {
		t.Errorf("%d edge requests failed authentication", n)
	}
}

type edgeAddr struct{ ID, Address string }
type edgeAddrs []edgeAddr
