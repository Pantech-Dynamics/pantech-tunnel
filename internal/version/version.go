// Package version holds the build's version, set at release time with
// -ldflags "-X github.com/pantech-dynamics/pantech-tunnel/internal/version.Version=1.2.3".
package version

// Version is the release version, or "dev" for a local build.
var Version = "dev"

// UserAgent is sent on every request to the Pantech API.
func UserAgent(program string) string {
	return program + "/" + Version
}
