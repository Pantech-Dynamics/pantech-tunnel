package client

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var tunnelName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,38}[a-z0-9]$`)

// ValidateTunnelName checks a name's shape before asking the API: 3-40
// lowercase letters, digits and dashes, starting with a letter, not
// ending with a dash, no "--". The API has the final word (blocked words,
// names in use).
func ValidateTunnelName(name string) error {
	if !tunnelName.MatchString(name) || strings.Contains(name, "--") {
		return fmt.Errorf("tunnel name %q: use 3-40 lowercase letters, digits and dashes, starting with a letter", name)
	}
	return nil
}

// ParseTarget reads "3000", ":3000", "localhost:3000" or "192.168.1.5:8080".
func ParseTarget(arg string) (host string, port int, err error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return "", 0, fmt.Errorf("give the local port to share, for example: pantech-tunnel http 3000")
	}
	h, p := "127.0.0.1", arg
	if strings.Contains(arg, ":") {
		var e error
		h, p, e = net.SplitHostPort(arg)
		if e != nil {
			return "", 0, fmt.Errorf("%q is not a port or host:port", arg)
		}
		if h == "" || strings.EqualFold(h, "localhost") {
			h = "127.0.0.1"
		}
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("%q is not a port between 1 and 65535", p)
	}
	if strings.ContainsAny(h, " /\\") {
		return "", 0, fmt.Errorf("%q is not a host name or address", h)
	}
	return h, n, nil
}
