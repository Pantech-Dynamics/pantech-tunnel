// Package protocol holds the constants the client and the edge must agree on.
package protocol

const (
	// FRPToken is the token of the embedded tunnel transport's own login
	// check. It is a fixed, public protocol constant and proves nothing:
	// every client carries it. A client is authenticated by its Pantech
	// tunnel credential, sent in the login metadata under MetaCredential and
	// checked by the edge with the Pantech API.
	FRPToken = "pantech-tunnel-protocol-1"

	// MetaCredential is the login metadata key that carries the tunnel
	// credential (ptc_…). The transport is TLS-only, so it never travels in
	// clear.
	MetaCredential = "pantech_credential"

	// ProxyTypeHTTP is the only tunnel type v1 serves.
	ProxyTypeHTTP = "http"

	// DefaultAPIURL is the Pantech API.
	DefaultAPIURL = "https://api.pantechdynamics.com"

	// CredentialPrefix starts every tunnel credential.
	CredentialPrefix = "ptc_"

	// SkipWarningHeader lets a request past the browser warning page.
	SkipWarningHeader = "Pantech-Skip-Warning"
)
