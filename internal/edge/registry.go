package edge

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

// staleCloseTTL bounds how long an expected close from a replaced session
// is waited for.
const staleCloseTTL = 2 * time.Minute

// hop is one client's TLS connection, relayed to the embedded tunnel
// server on loopback. Key is the relay's own address on that loopback
// connection: the tunnel server sees it as the client's address, which is
// how a login is tied back to the real client and its connection.
type hop struct {
	key        string
	clientAddr string
	closer     io.Closer
	opened     time.Time
}

// run is one logged-in client session.
type run struct {
	id            string
	credentialID  string
	credential    string // kept in memory only, to re-authorize; never logged
	clientAddress string
	clientVersion string
	os            string
	arch          string
	hostname      string
	connectedAt   time.Time
	hop           *hop
}

// openProxy is one tunnel a session serves here.
type openProxy struct {
	runID        string
	tunnelID     string
	name         string
	hostnames    []string
	interstitial bool
	connectedAt  time.Time
}

// Route is what the front needs to serve a host name.
type Route struct {
	TunnelID string
	Name     string
	RunID    string
	// Interstitial is true only on the tunnel's own host name of a tunnel
	// that shows the warning page; never on a custom domain.
	Interstitial bool
}

// Registry is the edge's live state: relayed connections, sessions, the
// tunnels they serve, and the host names routed to them. It holds only
// what the Pantech API authorized.
type Registry struct {
	mu          sync.RWMutex
	domain      string
	hops        map[string]*hop
	runs        map[string]*run
	proxies     map[string]map[string]*openProxy // run id → tunnel name
	hosts       map[string]map[string]Route      // host → run id → route
	staleCloses map[string]time.Time             // run id + "\x00" + name → expiry
	now         func() time.Time
}

// NewRegistry returns an empty registry for a tunnels domain.
func NewRegistry(domain string, now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{
		domain: strings.ToLower(domain), hops: map[string]*hop{}, runs: map[string]*run{},
		proxies: map[string]map[string]*openProxy{}, hosts: map[string]map[string]Route{},
		staleCloses: map[string]time.Time{}, now: now,
	}
}

func credentialHash(c string) string {
	sum := sha256.Sum256([]byte(c))
	return hex.EncodeToString(sum[:8])
}

// AddHop records a relayed connection.
func (r *Registry) AddHop(key, clientAddr string, closer io.Closer) *hop {
	h := &hop{key: key, clientAddr: clientAddr, closer: closer, opened: r.now()}
	r.mu.Lock()
	r.hops[key] = h
	r.mu.Unlock()
	return h
}

// HopClosed forgets a relayed connection, and the session that used it
// with every route it held, unless a newer connection took the session.
func (r *Registry) HopClosed(h *hop) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hops[h.key] == h {
		delete(r.hops, h.key)
	}
	for id, ru := range r.runs {
		if ru.hop == h {
			r.dropRunLocked(id)
		}
	}
}

// ClientAddrOf returns the real client address behind a relayed
// connection's loopback address, and whether it is known.
func (r *Registry) ClientAddrOf(key string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	h, ok := r.hops[key]
	if !ok {
		return "", false
	}
	return h.clientAddr, true
}

// LoginInfo describes an authorized login.
type LoginInfo struct {
	RunID, CredentialID, Credential                       string
	ClientAddress, ClientVersion, OS, Arch, Hostname, Hop string
}

// Login records an authorized session. A session id seen before (a client
// reconnecting) replaces the old session: its tunnels are dropped now, and
// the closes the tunnel server will send for them later are ignored.
func (r *Registry) Login(info LoginInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.expireStaleLocked(now)
	if old, ok := r.runs[info.RunID]; ok {
		for name := range r.proxies[old.id] {
			r.staleCloses[info.RunID+"\x00"+name] = now.Add(staleCloseTTL)
		}
		r.dropRunLocked(old.id)
	}
	r.runs[info.RunID] = &run{
		id: info.RunID, credentialID: info.CredentialID, credential: info.Credential,
		clientAddress: info.ClientAddress, clientVersion: info.ClientVersion, os: info.OS, arch: info.Arch,
		hostname: info.Hostname, connectedAt: now, hop: r.hops[info.Hop],
	}
}

// RunCredential returns the credential id of a session logged in here.
func (r *Registry) RunCredential(runID string) (string, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ru, ok := r.runs[runID]
	if !ok {
		return "", false
	}
	return ru.credentialID, true
}

// HasRun reports whether a session is logged in here.
func (r *Registry) HasRun(runID string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.runs[runID]
	return ok
}

// OpenProxy records an authorized tunnel and routes its host names.
func (r *Registry) OpenProxy(runID, name string, a apiwire.AuthorizeProxyResponse) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.runs[runID]; !ok {
		return false
	}
	if old, ok := r.proxies[runID][name]; ok {
		r.unrouteLocked(old)
	}
	p := &openProxy{runID: runID, tunnelID: a.TunnelID, name: name, interstitial: a.Interstitial, connectedAt: r.now()}
	for _, h := range a.Hostnames {
		p.hostnames = append(p.hostnames, strings.ToLower(h))
	}
	if r.proxies[runID] == nil {
		r.proxies[runID] = map[string]*openProxy{}
	}
	r.proxies[runID][name] = p
	primary := strings.ToLower(name) + "." + r.domain
	for _, h := range p.hostnames {
		if r.hosts[h] == nil {
			r.hosts[h] = map[string]Route{}
		}
		r.hosts[h][runID] = Route{TunnelID: p.tunnelID, Name: name, RunID: runID, Interstitial: p.interstitial && h == primary}
	}
	return true
}

// CloseProxy forgets a tunnel the tunnel server closed.
func (r *Registry) CloseProxy(runID, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := runID + "\x00" + name
	if exp, ok := r.staleCloses[key]; ok {
		delete(r.staleCloses, key)
		if r.now().Before(exp) {
			return
		}
	}
	if p, ok := r.proxies[runID][name]; ok {
		r.unrouteLocked(p)
		delete(r.proxies[runID], name)
	}
}

// Disconnect ends a session at once: its routes go now, and its
// connection is closed so the tunnel server drops it. The client
// reconnects on its own and is authorized again from scratch.
func (r *Registry) Disconnect(runID string) bool {
	r.mu.Lock()
	ru, ok := r.runs[runID]
	var h *hop
	if ok {
		h = ru.hop
		r.dropRunLocked(runID)
	}
	r.mu.Unlock()
	if h != nil && h.closer != nil {
		_ = h.closer.Close()
	}
	return ok
}

// DisconnectAll ends every session (graceful shutdown).
func (r *Registry) DisconnectAll() {
	r.mu.RLock()
	ids := make([]string, 0, len(r.runs))
	for id := range r.runs {
		ids = append(ids, id)
	}
	r.mu.RUnlock()
	for _, id := range ids {
		r.Disconnect(id)
	}
}

// Lookup returns the route for a host name.
func (r *Registry) Lookup(host string) (Route, bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, rt := range r.hosts[host] {
		return rt, true
	}
	return Route{}, false
}

// Sessions lists every session with a tunnel open here, for the report.
func (r *Registry) Sessions() []apiwire.Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []apiwire.Session{}
	for runID, ps := range r.proxies {
		ru := r.runs[runID]
		if ru == nil {
			continue
		}
		for _, p := range ps {
			out = append(out, apiwire.Session{
				RunID: runID, TunnelID: p.tunnelID, CredentialID: ru.credentialID,
				ClientAddress: ru.clientAddress, ClientVersion: ru.clientVersion, OS: ru.os, Arch: ru.arch,
				ConnectedAt: p.connectedAt.UTC(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TunnelID != out[j].TunnelID {
			return out[i].TunnelID < out[j].TunnelID
		}
		return out[i].RunID < out[j].RunID
	})
	return out
}

// Counts returns sessions, open tunnels and routed host names.
func (r *Registry) Counts() (sessions, tunnels, hosts int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ps := range r.proxies {
		tunnels += len(ps)
	}
	return len(r.runs), tunnels, len(r.hosts)
}

func (r *Registry) dropRunLocked(id string) {
	for _, p := range r.proxies[id] {
		r.unrouteLocked(p)
	}
	delete(r.proxies, id)
	delete(r.runs, id)
}

func (r *Registry) unrouteLocked(p *openProxy) {
	for _, h := range p.hostnames {
		if m := r.hosts[h]; m != nil {
			delete(m, p.runID)
			if len(m) == 0 {
				delete(r.hosts, h)
			}
		}
	}
}

func (r *Registry) expireStaleLocked(now time.Time) {
	for k, exp := range r.staleCloses {
		if !now.Before(exp) {
			delete(r.staleCloses, k)
		}
	}
}
