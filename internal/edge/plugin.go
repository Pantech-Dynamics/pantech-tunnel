package edge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	plugin "github.com/fatedier/frp/pkg/plugin/server"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/protocol"
)

// maxPluginBody bounds one plugin call from the tunnel server.
const maxPluginBody = 1 << 20

// PluginHandler answers the embedded tunnel server's plugin calls, on a
// loopback listener at a random path only the tunnel server is told, so
// no other local process can drive it. Every decision is the Pantech API's.
type PluginHandler struct {
	path string
	reg  *Registry
	cp   ControlPlane
	log  *slog.Logger
}

// NewPluginHandler returns a handler with a fresh random path.
func NewPluginHandler(reg *Registry, cp ControlPlane, log *slog.Logger) (*PluginHandler, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &PluginHandler{path: "/plugin/" + hex.EncodeToString(b), reg: reg, cp: cp, log: log}, nil
}

// Path is where the tunnel server must send its calls.
func (p *PluginHandler) Path() string { return p.path }

type pluginRequest struct {
	Version string          `json:"version"`
	Op      string          `json:"op"`
	Content json.RawMessage `json:"content"`
}

func (p *PluginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != p.path {
		http.NotFound(w, r)
		return
	}
	var req pluginRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPluginBody))
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var resp plugin.Response
	switch req.Op {
	case plugin.OpLogin:
		resp = p.login(r.Context(), req.Content)
	case plugin.OpNewProxy:
		resp = p.newProxy(r.Context(), req.Content)
	case plugin.OpCloseProxy:
		resp = p.closeProxy(req.Content)
	case plugin.OpPing:
		var c plugin.PingContent
		resp = p.requireRun(req.Content, &c, func() string { return c.User.RunID })
	case plugin.OpNewWorkConn:
		var c plugin.NewWorkConnContent
		resp = p.requireRun(req.Content, &c, func() string { return c.User.RunID })
	case plugin.OpNewUserConn:
		var c plugin.NewUserConnContent
		resp = p.requireRun(req.Content, &c, func() string { return c.User.RunID })
	default:
		resp = reject("This request is not supported by Pantech Tunnel.")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func reject(reason string) plugin.Response {
	return plugin.Response{Reject: true, RejectReason: reason}
}

func (p *PluginHandler) login(ctx context.Context, raw json.RawMessage) plugin.Response {
	var c plugin.LoginContent
	if err := json.Unmarshal(raw, &c); err != nil {
		return reject("This client sent a login Pantech Tunnel does not understand.")
	}
	cred := c.Metas[protocol.MetaCredential]
	if !strings.HasPrefix(cred, protocol.CredentialPrefix) || len(cred) > 128 {
		return reject("This client did not send a Pantech Tunnel credential. Run pantech-tunnel login first.")
	}
	clientAddr, ok := p.reg.ClientAddrOf(c.ClientAddress)
	if !ok {
		// Not a connection the edge relayed: refuse.
		return reject("This connection is not allowed.")
	}
	if c.RunID == "" {
		id, err := newRunID()
		if err != nil {
			return reject("Pantech Tunnel could not start this session. The client will retry.")
		}
		c.RunID = id
	}
	host := hostOnly(clientAddr)
	login, err := p.cp.Login(ctx, apiwire.LoginRequest{
		Credential: cred, RunID: c.RunID, ClientVersion: trim(c.Version, 64), OS: trim(c.Os, 32), Arch: trim(c.Arch, 32),
		Hostname: trim(c.Hostname, 255), ClientAddress: host,
	})
	if err != nil {
		p.log.Info("client login refused", "run_id", c.RunID, "client_address", host, "reason", refusalReason(err))
		return reject(refusalReason(err))
	}
	// A client resuming a session sends its run id back. Only the same
	// credential may resume it: a run id from another credential would
	// otherwise replace that session and cut its tunnels.
	if owner, ok := p.reg.RunCredential(c.RunID); ok && owner != login.CredentialID {
		id, err := newRunID()
		if err != nil {
			return reject("Pantech Tunnel could not start this session. The client will retry.")
		}
		p.log.Warn("client sent another credential's run id; starting a new session", "credential_id", login.CredentialID, "client_address", host)
		c.RunID = id
	}
	p.reg.Login(LoginInfo{
		RunID: c.RunID, CredentialID: login.CredentialID, Credential: cred, ClientAddress: host,
		ClientVersion: trim(c.Version, 64), OS: trim(c.Os, 32), Arch: trim(c.Arch, 32), Hostname: trim(c.Hostname, 255), Hop: c.ClientAddress,
	})
	p.log.Info("client logged in", "run_id", c.RunID, "credential_id", login.CredentialID, "client_address", host)
	// The tunnel server's own user prefix is never used: names are global.
	c.User = ""
	return plugin.Response{Unchange: false, Content: c}
}

func (p *PluginHandler) newProxy(ctx context.Context, raw json.RawMessage) plugin.Response {
	var c plugin.NewProxyContent
	if err := json.Unmarshal(raw, &c); err != nil {
		return reject("This client sent a tunnel Pantech Tunnel does not understand.")
	}
	if !p.reg.HasRun(c.User.RunID) {
		return reject("This session is not logged in. The client will reconnect.")
	}
	if c.ProxyType != protocol.ProxyTypeHTTP {
		return reject("Only HTTP tunnels are supported.")
	}
	cred := c.User.Metas[protocol.MetaCredential]
	a, err := p.cp.Authorize(ctx, apiwire.AuthorizeProxyRequest{
		Credential: cred, RunID: c.User.RunID, Tunnel: trim(c.ProxyName, 64), ProxyType: c.ProxyType,
	})
	if err != nil {
		p.log.Info("tunnel refused", "run_id", c.User.RunID, "tunnel", trim(c.ProxyName, 64), "reason", refusalReason(err))
		return reject(refusalReason(err))
	}
	if len(a.Hostnames) == 0 || a.TunnelID == "" {
		return reject("Pantech Tunnel could not open this tunnel right now. The client will retry.")
	}
	if !p.reg.OpenProxy(c.User.RunID, c.ProxyName, a) {
		return reject("This session is not logged in. The client will reconnect.")
	}
	// Exactly the host names the API authorized, and nothing a client could
	// use to reach another tunnel's traffic.
	c.CustomDomains = append([]string(nil), a.Hostnames...)
	c.SubDomain = ""
	c.Locations = nil
	c.Group, c.GroupKey = "", ""
	c.RouteByHTTPUser, c.HTTPUser, c.HTTPPwd = "", "", ""
	c.RemotePort = 0
	c.Multiplexer = ""
	c.Sk, c.AllowUsers = "", nil
	// Visitors always arrive over HTTPS at the front; the tunnel server
	// would otherwise say http. No other request header is set for the
	// client, so it cannot overwrite forwarding headers.
	c.Headers = map[string]string{"X-Forwarded-Proto": "https"}
	p.log.Info("tunnel opened", "run_id", c.User.RunID, "tunnel_id", a.TunnelID, "hostnames", a.Hostnames)
	return plugin.Response{Unchange: false, Content: c}
}

func (p *PluginHandler) closeProxy(raw json.RawMessage) plugin.Response {
	var c plugin.CloseProxyContent
	if err := json.Unmarshal(raw, &c); err == nil {
		p.reg.CloseProxy(c.User.RunID, c.ProxyName)
	}
	return plugin.Response{Unchange: true}
}

// requireRun refuses work for a session the edge does not hold (ended,
// or never authorized).
func (p *PluginHandler) requireRun(raw json.RawMessage, into any, runID func() string) plugin.Response {
	if err := json.Unmarshal(raw, into); err != nil || !p.reg.HasRun(runID()) {
		return reject("This session has ended. The client will reconnect.")
	}
	return plugin.Response{Unchange: true}
}

func newRunID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
