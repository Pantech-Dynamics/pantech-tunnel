// Package service installs `pantech-tunnel http …` as a background
// service: a systemd unit on Linux, a launchd agent on macOS and a
// Windows service. The unit texts are generated here and tested; the
// install itself calls the system's own tool.
package service

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Spec is one tunnel to run as a service.
type Spec struct {
	// Name is the tunnel's name; it names the service.
	Name string
	// Executable is the absolute path of pantech-tunnel.
	Executable string
	// Args are the arguments after the executable (http 3000 --name x …).
	Args []string
	// CredentialFile is the absolute path of the credential the service
	// uses (a service may run as another user, with another home).
	CredentialFile string
	// User runs a system-wide Linux unit as this user (empty: a user unit).
	User string
}

var safeName = regexp.MustCompile(`^[a-z][a-z0-9-]{1,38}[a-z0-9]$`)

// Validate refuses anything that could break out of a unit file.
func (s Spec) Validate() error {
	if !safeName.MatchString(s.Name) {
		return errors.New("service name must be a tunnel name")
	}
	if s.Executable == "" || !strings.HasPrefix(s.Executable, "/") && !isWindowsAbs(s.Executable) {
		return errors.New("the executable path must be absolute")
	}
	if s.CredentialFile == "" || !strings.HasPrefix(s.CredentialFile, "/") && !isWindowsAbs(s.CredentialFile) {
		return errors.New("the credential path must be absolute")
	}
	for _, v := range []string{s.Executable, s.CredentialFile} {
		if strings.ContainsAny(v, "\n\r\x00\"`$%") {
			return fmt.Errorf("unsupported character in %q", v)
		}
	}
	for _, v := range append([]string{s.User}, s.Args...) {
		if strings.ContainsAny(v, "\n\r\x00\"'`$%\\;&|<>") {
			return fmt.Errorf("unsupported character in %q", v)
		}
	}
	if s.User != "" && !regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`).MatchString(s.User) {
		return errors.New("invalid user name")
	}
	return nil
}

// CheckWindowsServiceExecutable refuses to install a Windows service
// (which runs as LocalSystem) from a folder ordinary users can write, such
// as Downloads or the desktop: replacing the program there would run any
// program as LocalSystem. It accepts only Program Files and the Windows
// folder, which only administrators can change.
func CheckWindowsServiceExecutable(exe string, getenv func(string) string) error {
	clean := strings.ToLower(strings.ReplaceAll(exe, "/", `\`))
	plain := isWindowsAbs(clean) && !strings.Contains(clean, `\..\`) && !strings.Contains(clean, `\.\`)
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"} {
		dir := strings.TrimRight(strings.ToLower(strings.ReplaceAll(getenv(env), "/", `\`)), `\`)
		if plain && isWindowsAbs(dir+`\`) && strings.HasPrefix(clean, dir+`\`) {
			return nil
		}
	}
	return fmt.Errorf("a Windows service runs as LocalSystem, so pantech-tunnel.exe must be in a folder only administrators can change. "+
		"Copy it to %s\\Pantech Tunnel\\pantech-tunnel.exe and run the install from there (now: %s)", programFiles(getenv), exe)
}

func programFiles(getenv func(string) string) string {
	if p := getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

func isWindowsAbs(p string) bool {
	return len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

// SystemdUnitName is the unit's file name.
func SystemdUnitName(name string) string { return "pantech-tunnel-" + name + ".service" }

// LaunchdLabel is the agent's label.
func LaunchdLabel(name string) string { return "com.pantechdynamics.tunnel." + name }

// WindowsServiceName is the service's name.
func WindowsServiceName(name string) string { return "PantechTunnel-" + name }

func commandLine(s Spec) []string {
	return append([]string{s.Executable, "--credential-file", s.CredentialFile}, s.Args...)
}

// SystemdUnit renders the unit. It restarts the tunnel when it exits and
// runs it with the hardening a user program allows.
func SystemdUnit(s Spec) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Unit]\nDescription=Pantech Tunnel %s\nAfter=network-online.target\nWants=network-online.target\n\n", s.Name)
	b.WriteString("[Service]\nType=simple\n")
	if s.User != "" {
		fmt.Fprintf(&b, "User=%s\n", s.User)
	}
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(quoteAll(commandLine(s)), " "))
	b.WriteString("Restart=always\nRestartSec=5\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=full\n\n")
	b.WriteString("[Install]\n")
	if s.User != "" {
		b.WriteString("WantedBy=multi-user.target\n")
	} else {
		b.WriteString("WantedBy=default.target\n")
	}
	return b.String(), nil
}

func quoteAll(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if a == "" || strings.ContainsAny(a, " \t") {
			out[i] = `"` + a + `"`
		} else {
			out[i] = a
		}
	}
	return out
}

// LaunchdPlist renders the agent.
func LaunchdPlist(s Spec, logPath string) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
`)
	fmt.Fprintf(&b, "  <key>Label</key>\n  <string>%s</string>\n", xmlEscape(LaunchdLabel(s.Name)))
	b.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, a := range commandLine(s) {
		fmt.Fprintf(&b, "    <string>%s</string>\n", xmlEscape(a))
	}
	b.WriteString("  </array>\n  <key>RunAtLoad</key>\n  <true/>\n  <key>KeepAlive</key>\n  <true/>\n")
	fmt.Fprintf(&b, "  <key>StandardOutPath</key>\n  <string>%s</string>\n  <key>StandardErrorPath</key>\n  <string>%s</string>\n", xmlEscape(logPath), xmlEscape(logPath))
	b.WriteString("</dict>\n</plist>\n")
	return b.String(), nil
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

// WindowsArgs is the service's command line after the executable: the
// service mode wraps the tunnel so the service manager can stop it.
func WindowsArgs(s Spec) []string {
	return append([]string{"service", "run", "--name", s.Name, "--credential-file", s.CredentialFile, "--"}, s.Args...)
}
