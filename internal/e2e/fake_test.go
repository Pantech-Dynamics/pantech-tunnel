package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/edgeauth"
)

// testPKI is a throwaway CA and a leaf for *.pfargotunnel.test and localhost.
type testPKI struct {
	caPEM, certPEM, keyPEM []byte
	pool                   *x509.CertPool
	notAfter               time.Time
}

func newPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pantech-tunnel test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	notAfter := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "*.pfargotunnel.test"},
		DNSNames:  []string{"*.pfargotunnel.test", "pfargotunnel.test", "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return testPKI{
		caPEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		pool:    pool, notAfter: notAfter,
	}
}

// fakeAPI implements the client and edge APIs as the contract says.
type fakeAPI struct {
	t         *testing.T
	pki       testPKI
	tokens    map[string]string
	edgeAddrs []apiwire.Edge

	mu           sync.Mutex
	takenDown    map[string]bool
	interstitial bool
	reports      []apiwire.ReportRequest
	seenReports  map[string]bool
	tunnels      map[string]apiwire.Tunnel

	unauthenticated atomic.Int64
	logins          atomic.Int64
	authorizes      atomic.Int64
}

const (
	goodCredential    = "ptc_good_0123456789"
	revokedCredential = "ptc_revoked_0123456789"
	orgID             = "org_test"
)

func newFakeAPI(t *testing.T, pki testPKI, tokens map[string]string) *fakeAPI {
	return &fakeAPI{t: t, pki: pki, tokens: tokens, takenDown: map[string]bool{}, seenReports: map[string]bool{},
		tunnels: map[string]apiwire.Tunnel{}, interstitial: true}
}

func problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": code, "status": status, "code": code, "detail": detail, "request_id": "req_test"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeAPI) tunnelFor(name string) apiwire.Tunnel {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.tunnels[name]
	if !ok {
		t = apiwire.Tunnel{ID: "tun_" + name, Name: name, Hostname: name + ".pfargotunnel.test", URL: "https://" + name + ".pfargotunnel.test",
			Status: "offline", Connections: []apiwire.Connection{}, CustomDomains: []apiwire.CustomDomainSummary{},
			RunCommand: "pantech-tunnel http 3000 --name " + name, CreatedAt: time.Now().UTC()}
		f.tunnels[name] = t
	}
	return t
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if strings.HasPrefix(r.URL.Path, "/public/v1/tunnel-edge/") {
		f.edge(w, r, body)
		return
	}
	f.client(w, r, body)
}

func (f *fakeAPI) client(w http.ResponseWriter, r *http.Request, body []byte) {
	cred := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if cred != goodCredential && cred != revokedCredential {
		problem(w, 401, "TUNNEL_CREDENTIAL_INVALID", "This tunnel credential is not valid.")
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == apiwire.ClientMePath:
		writeJSON(w, 200, apiwire.Me{CredentialID: "tuc_1", CredentialName: "laptop", OrganizationID: orgID, OrganizationName: "Test Org",
			Domain: "pfargotunnel.test", Edges: f.edgeAddrs})
	case r.Method == http.MethodGet && r.URL.Path == apiwire.ClientTunnelsPath:
		f.mu.Lock()
		list := apiwire.TunnelList{Data: []apiwire.Tunnel{}}
		for _, t := range f.tunnels {
			list.Data = append(list.Data, t)
		}
		f.mu.Unlock()
		writeJSON(w, 200, list)
	case r.Method == http.MethodPost && r.URL.Path == apiwire.ClientTunnelsPath:
		var req apiwire.CreateTunnelRequest
		_ = json.Unmarshal(body, &req)
		if req.Name == "" {
			req.Name = "random" + fmt.Sprint(time.Now().UnixNano()%100000)
		}
		writeJSON(w, 201, f.tunnelFor(req.Name))
	default:
		problem(w, 404, "NOT_FOUND", "Not found.")
	}
}

func (f *fakeAPI) edge(w http.ResponseWriter, r *http.Request, body []byte) {
	if _, err := edgeauth.Verify(r.Header.Get("Authorization"), func(id string) string { return f.tokens[id] }, time.Now(), r.Method, r.URL.Path, r.URL.RawQuery, body); err != nil {
		f.unauthenticated.Add(1)
		problem(w, 401, "TUNNEL_EDGE_UNAUTHENTICATED", "Not authenticated.")
		return
	}
	switch r.URL.Path {
	case apiwire.EdgeLoginPath:
		f.logins.Add(1)
		var req apiwire.LoginRequest
		_ = json.Unmarshal(body, &req)
		if req.Credential == revokedCredential {
			problem(w, 401, "TUNNEL_CREDENTIAL_INVALID", "This tunnel credential was revoked. Log in again with pantech-tunnel login.")
			return
		}
		if req.Credential != goodCredential || req.RunID == "" || req.ClientAddress != "127.0.0.1" {
			problem(w, 401, "TUNNEL_CREDENTIAL_INVALID", "This tunnel credential is not valid.")
			return
		}
		writeJSON(w, 200, apiwire.LoginResponse{CredentialID: "tuc_1", OrganizationID: orgID})
	case apiwire.EdgeAuthorizePath:
		f.authorizes.Add(1)
		var req apiwire.AuthorizeProxyRequest
		_ = json.Unmarshal(body, &req)
		if req.ProxyType != "http" {
			problem(w, 422, "TUNNEL_PROXY_TYPE_UNSUPPORTED", "Only HTTP tunnels are supported.")
			return
		}
		f.mu.Lock()
		_, known := f.tunnels[req.Tunnel]
		down := f.takenDown[req.Tunnel]
		inter := f.interstitial
		f.mu.Unlock()
		if !known {
			problem(w, 404, "TUNNEL_NOT_FOUND", "Your organization has no tunnel of that name.")
			return
		}
		if down {
			problem(w, 409, "TUNNEL_TAKEN_DOWN", "This tunnel was taken down by Pantech.")
			return
		}
		writeJSON(w, 200, apiwire.AuthorizeProxyResponse{TunnelID: "tun_" + req.Tunnel, OrganizationID: orgID,
			Hostnames: []string{req.Tunnel + ".pfargotunnel.test"}, Interstitial: inter})
	case apiwire.EdgeReportPath:
		var req apiwire.ReportRequest
		if err := json.Unmarshal(body, &req); err != nil || req.BootID == "" || req.Sequence < 1 {
			problem(w, 422, "VALIDATION_FAILED", "Malformed report.")
			return
		}
		resp := apiwire.ReportResponse{Disconnect: []apiwire.Disconnect{}}
		f.mu.Lock()
		key := fmt.Sprintf("%s/%d", req.BootID, req.Sequence)
		if !f.seenReports[key] {
			f.seenReports[key] = true
			f.reports = append(f.reports, req)
		}
		for _, s := range req.Sessions {
			if f.takenDown[strings.TrimPrefix(s.TunnelID, "tun_")] {
				resp.Disconnect = append(resp.Disconnect, apiwire.Disconnect{RunID: s.RunID, TunnelID: s.TunnelID, Reason: apiwire.ReasonTakenDown})
			}
		}
		f.mu.Unlock()
		writeJSON(w, 200, resp)
	case apiwire.EdgeCertificatesPath:
		etag := `"certs-1"`
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		writeJSON(w, 200, apiwire.CertificatesResponse{ETag: etag, Certificates: []apiwire.Certificate{{
			Names: []string{"*.pfargotunnel.test", "localhost"}, CertificatePEM: string(f.pki.certPEM), PrivateKeyPEM: string(f.pki.keyPEM), NotAfter: f.pki.notAfter,
		}}})
	default:
		problem(w, 404, "NOT_FOUND", "Not found.")
	}
}

// usageFor sums every report's usage for a tunnel.
func (f *fakeAPI) usageFor(tunnelID string) (in, out, requests int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.reports {
		for _, u := range r.Usage {
			if u.TunnelID == tunnelID {
				in += u.BytesIn
				out += u.BytesOut
				requests += u.Requests
			}
		}
	}
	return
}

func (f *fakeAPI) lastSessions() []apiwire.Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reports) == 0 {
		return nil
	}
	return f.reports[len(f.reports)-1].Sessions
}

func (f *fakeAPI) setTakenDown(name string, down bool) {
	f.mu.Lock()
	f.takenDown[name] = down
	f.mu.Unlock()
}

func (e edgeAddrs) toWire() []apiwire.Edge {
	out := make([]apiwire.Edge, len(e))
	for i, a := range e {
		out[i] = apiwire.Edge{ID: a.ID, Address: a.Address}
	}
	return out
}
