package edge

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	plugin "github.com/fatedier/frp/pkg/plugin/server"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/protocol"
)

func callPlugin(t *testing.T, h *PluginHandler, path, op string, content any) (int, plugin.Response, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"version": "0.1.0", "op": op, "content": content})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body)))
	var raw struct {
		plugin.Response
		Content map[string]any `json:"content"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	return rec.Code, raw.Response, raw.Content
}

func TestPluginLoginAndProxy(t *testing.T) {
	t.Parallel()
	reg := NewRegistry("pfargotunnel.com", nil)
	reg.AddHop("127.0.0.1:6000", "203.0.113.9:5555", nil)
	var gotLogin apiwire.LoginRequest
	cp := &fakeCP{
		login: func(r apiwire.LoginRequest) (apiwire.LoginResponse, error) {
			gotLogin = r
			if r.Credential != "ptc_good" {
				return apiwire.LoginResponse{}, &apiclient.Problem{Status: 401, Code: "TUNNEL_CREDENTIAL_INVALID", Detail: "This tunnel credential was revoked."}
			}
			return apiwire.LoginResponse{CredentialID: "tuc_1", OrganizationID: "org_1"}, nil
		},
		authorize: func(r apiwire.AuthorizeProxyRequest) (apiwire.AuthorizeProxyResponse, error) {
			if r.Tunnel != "myapp" {
				return apiwire.AuthorizeProxyResponse{}, &apiclient.Problem{Status: 404, Code: "TUNNEL_NOT_FOUND", Detail: "No such tunnel."}
			}
			return apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", OrganizationID: "org_1", Hostnames: []string{"myapp.pfargotunnel.com"}}, nil
		},
	}
	h, _ := NewPluginHandler(reg, cp, quietLog())

	// Only the secret path answers.
	if code, _, _ := callPlugin(t, h, "/plugin/guess", plugin.OpLogin, map[string]any{}); code != 404 {
		t.Fatalf("wrong path answered %d", code)
	}
	login := func(cred, addr string) (plugin.Response, map[string]any) {
		_, resp, content := callPlugin(t, h, h.Path(), plugin.OpLogin, map[string]any{
			"version": "0.72.1", "os": "linux", "arch": "amd64", "user": "attacker",
			"metas": map[string]string{protocol.MetaCredential: cred}, "client_address": addr,
		})
		return resp, content
	}
	if resp, _ := login("", "127.0.0.1:6000"); !resp.Reject {
		t.Fatal("login without a credential accepted")
	}
	if resp, _ := login("ptc_good", "127.0.0.1:9999"); !resp.Reject {
		t.Fatal("login from a connection the edge did not relay accepted")
	}
	if resp, _ := login("ptc_bad", "127.0.0.1:6000"); !resp.Reject || resp.RejectReason != "This tunnel credential was revoked." {
		t.Fatalf("refusal reason %q", resp.RejectReason)
	}
	resp, content := login("ptc_good", "127.0.0.1:6000")
	if resp.Reject || resp.Unchange {
		t.Fatalf("login %+v", resp)
	}
	runID, _ := content["run_id"].(string)
	if runID == "" || content["user"] != nil && content["user"] != "" {
		t.Fatalf("login rewrite %+v", content)
	}
	if gotLogin.ClientAddress != "203.0.113.9" || gotLogin.RunID != runID {
		t.Fatalf("API got %+v", gotLogin)
	}

	newProxy := func(name, typ string) (plugin.Response, map[string]any) {
		_, r, c := callPlugin(t, h, h.Path(), plugin.OpNewProxy, map[string]any{
			"user":       map[string]any{"run_id": runID, "metas": map[string]string{protocol.MetaCredential: "ptc_good"}},
			"proxy_name": name, "proxy_type": typ, "custom_domains": []string{"victim.pfargotunnel.com"}, "subdomain": "x",
			"group": "g", "group_key": "k", "headers": map[string]string{"X-Forwarded-For": "6.6.6.6"},
		})
		return r, c
	}
	if r, _ := newProxy("myapp", "tcp"); !r.Reject {
		t.Fatal("a tcp tunnel was accepted")
	}
	if r, _ := newProxy("other", "http"); !r.Reject || r.RejectReason != "No such tunnel." {
		t.Fatalf("unknown tunnel: %+v", r)
	}
	r, c := newProxy("myapp", "http")
	if r.Reject {
		t.Fatalf("refused: %s", r.RejectReason)
	}
	domains, _ := c["custom_domains"].([]any)
	if len(domains) != 1 || domains[0] != "myapp.pfargotunnel.com" || c["subdomain"] != nil && c["subdomain"] != "" || c["group"] != nil && c["group"] != "" {
		t.Fatalf("proxy not rewritten to the authorized names: %+v", c)
	}
	headers, _ := c["headers"].(map[string]any)
	if len(headers) != 1 || headers["X-Forwarded-Proto"] != "https" {
		t.Fatalf("client headers survived: %+v", headers)
	}
	if _, ok := reg.Lookup("myapp.pfargotunnel.com"); !ok {
		t.Fatal("route not recorded")
	}
	// Work for a session the edge does not hold is refused.
	_, r, _ = callPlugin(t, h, h.Path(), plugin.OpNewWorkConn, map[string]any{"user": map[string]any{"run_id": "nope"}})
	if !r.Reject {
		t.Fatal("work connection for an unknown session accepted")
	}
	// Oversized body.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, h.Path(), strings.NewReader(`{"op":"Login","content":"`+strings.Repeat("a", 2<<20)+`"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body: %d", rec.Code)
	}
}

func TestRefusalReasonHidesInternals(t *testing.T) {
	t.Parallel()
	if got := refusalReason(&apiclient.Problem{Status: 503, Detail: "db host mysql-1 down"}); strings.Contains(got, "mysql") {
		t.Fatalf("leaked %q", got)
	}
	if got := refusalReason(&apiclient.Problem{Status: 409, Detail: "Taken down."}); got != "Taken down." {
		t.Fatalf("%q", got)
	}
}

// A client that sends another credential's run id gets a session of its
// own; the other session and its tunnels are untouched. The same
// credential resumes its own run id.
func TestPluginLoginCannotTakeOverAnotherCredentialsRun(t *testing.T) {
	t.Parallel()
	reg := NewRegistry("pfargotunnel.com", nil)
	reg.AddHop("127.0.0.1:6000", "203.0.113.9:5555", nil)
	reg.AddHop("127.0.0.1:6001", "198.51.100.66:5555", nil)
	cp := &fakeCP{
		login: func(r apiwire.LoginRequest) (apiwire.LoginResponse, error) {
			return apiwire.LoginResponse{CredentialID: "tuc_" + strings.TrimPrefix(r.Credential, "ptc_"), OrganizationID: "org_1"}, nil
		},
		authorize: func(apiwire.AuthorizeProxyRequest) (apiwire.AuthorizeProxyResponse, error) {
			return apiwire.AuthorizeProxyResponse{TunnelID: "tun_v", OrganizationID: "org_1", Hostnames: []string{"victim.pfargotunnel.com"}}, nil
		},
	}
	h, _ := NewPluginHandler(reg, cp, quietLog())
	login := func(cred, addr, runID string) map[string]any {
		_, resp, content := callPlugin(t, h, h.Path(), plugin.OpLogin, map[string]any{
			"version": "0.72.1", "run_id": runID, "metas": map[string]string{protocol.MetaCredential: cred}, "client_address": addr,
		})
		if resp.Reject {
			t.Fatalf("login refused: %s", resp.RejectReason)
		}
		return content
	}
	victimRun, _ := login("ptc_victim", "127.0.0.1:6000", "")["run_id"].(string)
	_, r, _ := callPlugin(t, h, h.Path(), plugin.OpNewProxy, map[string]any{
		"user": map[string]any{"run_id": victimRun, "metas": map[string]string{protocol.MetaCredential: "ptc_victim"}}, "proxy_name": "victim", "proxy_type": "http",
	})
	if r.Reject {
		t.Fatalf("victim proxy refused: %s", r.RejectReason)
	}
	attackerRun, _ := login("ptc_attacker", "127.0.0.1:6001", victimRun)["run_id"].(string)
	if attackerRun == "" || attackerRun == victimRun {
		t.Fatalf("attacker resumed the victim's run id %q", attackerRun)
	}
	if owner, ok := reg.RunCredential(victimRun); !ok || owner != "tuc_victim" {
		t.Fatalf("victim's session replaced: %q %v", owner, ok)
	}
	if _, ok := reg.Lookup("victim.pfargotunnel.com"); !ok {
		t.Fatal("victim's tunnel lost its route")
	}
	if again, _ := login("ptc_victim", "127.0.0.1:6000", victimRun)["run_id"].(string); again != victimRun {
		t.Fatalf("the same credential could not resume its run: %q", again)
	}
}
