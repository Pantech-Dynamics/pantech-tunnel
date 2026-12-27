package edge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validSettingsJSON() string {
	return `{"edge_id":"pantech-tunnel-edge-1","api_url":"https://api.pantechdynamics.com","token_file":"/etc/pantech-tunnel-edge/token"}`
}

func TestParseSettingsDefaults(t *testing.T) {
	t.Parallel()
	s, err := ParseSettings([]byte(validSettingsJSON()))
	if err != nil {
		t.Fatal(err)
	}
	if s.Domain != "pfargotunnel.com" || s.HTTPSAddr != ":443" || s.TunnelAddr != ":7000" || s.ReportSeconds != 15 || s.AdminAddr != "127.0.0.1:9180" {
		t.Errorf("defaults: %+v", s)
	}
}

func TestParseSettingsRefuses(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"unknown key":          `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","typo":1}`,
		"bad edge id":          `{"edge_id":"Edge_1","api_url":"https://api.pantechdynamics.com","token_file":"/t"}`,
		"http api":             `{"edge_id":"e1","api_url":"http://api.pantechdynamics.com","token_file":"/t"}`,
		"public admin":         `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","admin_addr":"0.0.0.0:9180"}`,
		"public internal port": `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","internal_vhost_addr":"0.0.0.0:7180"}`,
		"report too fast":      `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","report_seconds":0}`,
		"bad domain":           `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","domain":"nodot"}`,
		"zero rate":            `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","rate_limit":{"requests_per_second":0,"burst":1,"per_visitor_requests_per_second":1,"per_visitor_burst":1}}`,
		"tiny bandwidth":       `{"edge_id":"e1","api_url":"https://api.pantechdynamics.com","token_file":"/t","max_bandwidth_bytes_per_second":10}`,
		"not json":             `edge_id=e1`,
	}
	for name, raw := range cases {
		if _, err := ParseSettings([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadToken(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, _ := ParseSettings([]byte(validSettingsJSON()))
	s.TokenFile = filepath.Join(dir, "token")
	good := strings.Repeat("ab", 32)
	_ = os.WriteFile(s.TokenFile, []byte(good+"\n"), 0o600)
	if tok, err := s.ReadToken(); err != nil || tok != good {
		t.Fatalf("ReadToken = %q, %v", tok, err)
	}
	_ = os.WriteFile(s.TokenFile, []byte("not-a-token"), 0o600)
	if _, err := s.ReadToken(); err == nil || strings.Contains(err.Error(), "not-a-token") {
		t.Fatalf("bad token: %v (must not echo the value)", err)
	}
}
