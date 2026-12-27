package edge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
)

// RateLimit is the edge's per-tunnel and per-visitor request limits.
type RateLimit struct {
	RequestsPerSecond           float64 `json:"requests_per_second"`
	Burst                       int     `json:"burst"`
	PerVisitorRequestsPerSecond float64 `json:"per_visitor_requests_per_second"`
	PerVisitorBurst             int     `json:"per_visitor_burst"`
}

// Settings is /etc/pantech-tunnel-edge/settings.json.
type Settings struct {
	// EdgeID names this edge to the API (pantech-tunnel-edge-1).
	EdgeID string `json:"edge_id"`
	// APIURL is the Pantech API (https://api.pantechdynamics.com).
	APIURL string `json:"api_url"`
	// TokenFile holds this edge's token, lowercase hex.
	TokenFile string `json:"token_file"`
	// Domain is the tunnels' domain (pfargotunnel.com).
	Domain string `json:"domain"`
	// HTTPSAddr serves visitors over HTTPS (":443").
	HTTPSAddr string `json:"https_addr"`
	// HTTPAddr redirects visitors to HTTPS (":80").
	HTTPAddr string `json:"http_addr"`
	// TunnelAddr is where clients connect over TLS (":7000").
	TunnelAddr string `json:"tunnel_addr"`
	// AdminAddr serves health and metrics; loopback only.
	AdminAddr string `json:"admin_addr"`
	// StateDir keeps the last good certificates and the unsent report.
	StateDir string `json:"state_dir"`
	// ReportSeconds is how often sessions and traffic are reported (15).
	ReportSeconds int `json:"report_seconds"`
	// CertificatesSeconds is how often certificates are fetched (300).
	CertificatesSeconds int `json:"certificates_seconds"`
	// RateLimit bounds requests per tunnel and per visitor.
	RateLimit RateLimit `json:"rate_limit"`
	// MaxConnectionsPerTunnel caps a tunnel's requests in flight (1000).
	MaxConnectionsPerTunnel int `json:"max_connections_per_tunnel"`
	// MaxBandwidthBytesPerSecond caps each tunnel's bytes per second in
	// each direction; 0 (the default) is no cap.
	MaxBandwidthBytesPerSecond int64 `json:"max_bandwidth_bytes_per_second"`

	// InternalTunnelAddr and InternalVhostAddr are the embedded tunnel
	// server's loopback listeners (defaults 127.0.0.1:7100 and
	// 127.0.0.1:7180). Never reachable from outside.
	InternalTunnelAddr string `json:"internal_tunnel_addr"`
	InternalVhostAddr  string `json:"internal_vhost_addr"`
}

var (
	edgeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	tokenPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	labelPattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// DefaultSettings returns the defaults every field falls back to.
func DefaultSettings() Settings {
	return Settings{
		APIURL:                  "https://api.pantechdynamics.com",
		TokenFile:               "/etc/pantech-tunnel-edge/token",
		Domain:                  "pfargotunnel.com",
		HTTPSAddr:               ":443",
		HTTPAddr:                ":80",
		TunnelAddr:              ":7000",
		AdminAddr:               "127.0.0.1:9180",
		StateDir:                "/var/lib/pantech-tunnel-edge",
		ReportSeconds:           15,
		CertificatesSeconds:     300,
		RateLimit:               RateLimit{RequestsPerSecond: 100, Burst: 200, PerVisitorRequestsPerSecond: 20, PerVisitorBurst: 40},
		MaxConnectionsPerTunnel: 1000,
		InternalTunnelAddr:      "127.0.0.1:7100",
		InternalVhostAddr:       "127.0.0.1:7180",
	}
}

// LoadSettings reads and validates a settings file. Unknown keys are an
// error, so a typo never silently falls back to a default.
func LoadSettings(path string) (Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, fmt.Errorf("reading settings: %w", err)
	}
	return ParseSettings(data)
}

// ParseSettings decodes settings over the defaults and validates them.
func ParseSettings(data []byte) (Settings, error) {
	s := DefaultSettings()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("settings: %w", err)
	}
	if err := s.Validate(); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Validate checks every field, naming the field and what it expects.
func (s Settings) Validate() error {
	var errs []error
	if !edgeIDPattern.MatchString(s.EdgeID) {
		errs = append(errs, errors.New("edge_id: expected 1-63 lowercase letters, digits and dashes, like pantech-tunnel-edge-1"))
	}
	if _, err := apiclient.ValidateBaseURL(s.APIURL); err != nil {
		errs = append(errs, fmt.Errorf("api_url: %w", err))
	}
	if s.TokenFile == "" {
		errs = append(errs, errors.New("token_file: required"))
	}
	if !validDomain(s.Domain) {
		errs = append(errs, errors.New("domain: expected a domain name like pfargotunnel.com"))
	}
	for name, addr := range map[string]string{
		"https_addr": s.HTTPSAddr, "http_addr": s.HTTPAddr, "tunnel_addr": s.TunnelAddr,
		"internal_tunnel_addr": s.InternalTunnelAddr, "internal_vhost_addr": s.InternalVhostAddr, "admin_addr": s.AdminAddr,
	} {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			errs = append(errs, fmt.Errorf("%s: expected host:port or :port", name))
		}
	}
	for name, addr := range map[string]string{"admin_addr": s.AdminAddr, "internal_tunnel_addr": s.InternalTunnelAddr, "internal_vhost_addr": s.InternalVhostAddr} {
		if host, _, err := net.SplitHostPort(addr); err == nil && !apiclient.IsLoopbackHost(host) {
			errs = append(errs, fmt.Errorf("%s: must be a loopback address", name))
		}
	}
	if s.StateDir == "" {
		errs = append(errs, errors.New("state_dir: required"))
	}
	if s.ReportSeconds < 1 || s.ReportSeconds > 60 {
		errs = append(errs, errors.New("report_seconds: expected 1-60"))
	}
	if s.CertificatesSeconds < 10 || s.CertificatesSeconds > 3600 {
		errs = append(errs, errors.New("certificates_seconds: expected 10-3600"))
	}
	rl := s.RateLimit
	if rl.RequestsPerSecond <= 0 || rl.Burst < 1 || rl.PerVisitorRequestsPerSecond <= 0 || rl.PerVisitorBurst < 1 {
		errs = append(errs, errors.New("rate_limit: every rate must be above 0 and every burst at least 1"))
	}
	if s.MaxBandwidthBytesPerSecond < 0 || (s.MaxBandwidthBytesPerSecond > 0 && s.MaxBandwidthBytesPerSecond < 64<<10) {
		errs = append(errs, errors.New("max_bandwidth_bytes_per_second: expected 0 (no cap) or at least 65536"))
	}
	if s.MaxConnectionsPerTunnel < 1 {
		errs = append(errs, errors.New("max_connections_per_tunnel: expected at least 1"))
	}
	return errors.Join(errs...)
}

// ReadToken reads and checks the edge token file.
func (s Settings) ReadToken() (string, error) {
	data, err := os.ReadFile(s.TokenFile)
	if err != nil {
		return "", fmt.Errorf("reading token_file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if !tokenPattern.MatchString(token) {
		return "", fmt.Errorf("token_file: expected 64 lowercase hex characters, got %d characters", len(token))
	}
	return token, nil
}

// APIBase returns the validated API URL.
func (s Settings) APIBase() *url.URL {
	u, _ := apiclient.ValidateBaseURL(s.APIURL)
	return u
}

func (s Settings) reportInterval() time.Duration {
	return time.Duration(s.ReportSeconds) * time.Second
}

func (s Settings) certificatesInterval() time.Duration {
	return time.Duration(s.CertificatesSeconds) * time.Second
}

func validDomain(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}
