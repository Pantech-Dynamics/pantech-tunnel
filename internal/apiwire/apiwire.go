// Package apiwire holds the JSON shapes of the Pantech Tunnel client and edge
// APIs (/public/v1/tunnel-client and /public/v1/tunnel-edge).
package apiwire

import "time"

// Paths of the client API.
const (
	ClientEnrollPath  = "/public/v1/tunnel-client/enroll"
	ClientMePath      = "/public/v1/tunnel-client/me"
	ClientTunnelsPath = "/public/v1/tunnel-client/tunnels"
	// CredentialsPath is the public API route an API key creates a
	// credential on (pantech-tunnel login --api-key).
	CredentialsPath = "/public/v1/tunnel-credentials"
)

// Paths of the edge API.
const (
	EdgeLoginPath        = "/public/v1/tunnel-edge/login"
	EdgeAuthorizePath    = "/public/v1/tunnel-edge/proxies/authorize"
	EdgeReportPath       = "/public/v1/tunnel-edge/report"
	EdgeCertificatesPath = "/public/v1/tunnel-edge/certificates"
)

// Edge is one edge a client connects to.
type Edge struct {
	ID      string `json:"id"`
	Address string `json:"address"`
}

// Me is GET /tunnel-client/me.
type Me struct {
	CredentialID     string `json:"credential_id"`
	CredentialName   string `json:"credential_name"`
	OrganizationID   string `json:"organization_id"`
	OrganizationName string `json:"organization_name"`
	Domain           string `json:"domain"`
	Edges            []Edge `json:"edges"`
}

// EnrollRequest is POST /tunnel-client/enroll.
type EnrollRequest struct {
	Code       string `json:"code"`
	DeviceName string `json:"device_name,omitempty"`
}

// EnrollResponse is the enrol answer: Me plus the credential, once.
type EnrollResponse struct {
	Me
	Credential string `json:"credential"`
}

// Connection is one client session of a tunnel, on one edge.
type Connection struct {
	Edge          string    `json:"edge"`
	ClientVersion *string   `json:"client_version"`
	OS            *string   `json:"os"`
	Arch          *string   `json:"arch"`
	ClientAddress *string   `json:"client_address"`
	ConnectedAt   time.Time `json:"connected_at"`
}

// Traffic is a tunnel's traffic this month.
type Traffic struct {
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
	Requests int64 `json:"requests"`
}

// CustomDomainSummary is a custom domain as a tunnel lists it.
type CustomDomainSummary struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Status   string `json:"status"`
	Serving  bool   `json:"serving"`
}

// Tunnel is a reserved tunnel.
type Tunnel struct {
	ID               string                `json:"id"`
	Name             string                `json:"name"`
	Hostname         string                `json:"hostname"`
	URL              string                `json:"url"`
	Description      string                `json:"description"`
	Status           string                `json:"status"`
	TakedownReason   *string               `json:"takedown_reason"`
	Connections      []Connection          `json:"connections"`
	LastSeenAt       *time.Time            `json:"last_seen_at"`
	TrafficThisMonth Traffic               `json:"traffic_this_month"`
	CustomDomains    []CustomDomainSummary `json:"custom_domains"`
	RunCommand       string                `json:"run_command"`
	CreatedAt        time.Time             `json:"created_at"`
}

// TunnelList is a page of tunnels.
type TunnelList struct {
	Data       []Tunnel `json:"data"`
	NextCursor *string  `json:"next_cursor"`
}

// CreateTunnelRequest reserves a tunnel; an empty name asks for a random one.
type CreateTunnelRequest struct {
	Name string `json:"name,omitempty"`
}

// CreateCredentialRequest is POST /public/v1/tunnel-credentials.
type CreateCredentialRequest struct {
	Name       string `json:"name"`
	Enrollment bool   `json:"enrollment"`
}

// CreatedCredential is the answer to a credential create.
type CreatedCredential struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Status string  `json:"status"`
	Secret *string `json:"secret"`
}

// LoginRequest is POST /tunnel-edge/login.
type LoginRequest struct {
	Credential    string `json:"credential"`
	RunID         string `json:"run_id"`
	ClientVersion string `json:"client_version,omitempty"`
	OS            string `json:"os,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	ClientAddress string `json:"client_address,omitempty"`
}

// LoginResponse is the login answer.
type LoginResponse struct {
	CredentialID   string `json:"credential_id"`
	OrganizationID string `json:"organization_id"`
}

// AuthorizeProxyRequest is POST /tunnel-edge/proxies/authorize.
type AuthorizeProxyRequest struct {
	Credential    string `json:"credential"`
	RunID         string `json:"run_id"`
	Tunnel        string `json:"tunnel"`
	ProxyType     string `json:"proxy_type"`
	ClientAddress string `json:"client_address,omitempty"`
}

// AuthorizeProxyResponse is the authorize answer.
type AuthorizeProxyResponse struct {
	TunnelID       string   `json:"tunnel_id"`
	OrganizationID string   `json:"organization_id"`
	Hostnames      []string `json:"hostnames"`
	Interstitial   bool     `json:"interstitial"`
}

// Session is one client session with a tunnel open on an edge.
type Session struct {
	RunID         string    `json:"run_id"`
	TunnelID      string    `json:"tunnel_id"`
	CredentialID  string    `json:"credential_id"`
	ClientAddress string    `json:"client_address,omitempty"`
	ClientVersion string    `json:"client_version,omitempty"`
	OS            string    `json:"os,omitempty"`
	Arch          string    `json:"arch,omitempty"`
	ConnectedAt   time.Time `json:"connected_at"`
}

// Usage is one tunnel's traffic in one UTC hour.
type Usage struct {
	TunnelID string    `json:"tunnel_id"`
	Hour     time.Time `json:"hour"`
	BytesIn  int64     `json:"bytes_in"`
	BytesOut int64     `json:"bytes_out"`
	Requests int64     `json:"requests"`
}

// ReportRequest is POST /tunnel-edge/report.
type ReportRequest struct {
	BootID       string    `json:"boot_id"`
	Sequence     int64     `json:"sequence"`
	EdgeVersion  string    `json:"edge_version,omitempty"`
	UsageThrough time.Time `json:"usage_through"`
	Sessions     []Session `json:"sessions"`
	Usage        []Usage   `json:"usage"`
}

// Disconnect reasons.
const (
	ReasonDeleted           = "deleted"
	ReasonTakenDown         = "taken_down"
	ReasonCredentialRevoked = "credential_revoked"
	ReasonSuspended         = "suspended"
	ReasonUnavailable       = "unavailable"
	ReasonFreeDataExhausted = "free_data_exhausted"
	ReasonDomainsChanged    = "domains_changed"
)

// Disconnect names a session to end.
type Disconnect struct {
	RunID    string `json:"run_id"`
	TunnelID string `json:"tunnel_id"`
	Reason   string `json:"reason"`
}

// ReportResponse is the report answer.
type ReportResponse struct {
	Disconnect []Disconnect `json:"disconnect"`
}

// Certificate is one certificate the edge serves.
type Certificate struct {
	Names          []string  `json:"names"`
	CertificatePEM string    `json:"certificate_pem"`
	PrivateKeyPEM  string    `json:"private_key_pem"`
	NotAfter       time.Time `json:"not_after"`
}

// CertificatesResponse is GET /tunnel-edge/certificates.
type CertificatesResponse struct {
	ETag         string        `json:"etag"`
	Certificates []Certificate `json:"certificates"`
}
