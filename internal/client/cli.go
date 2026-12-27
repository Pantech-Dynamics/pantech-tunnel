// Package client is the pantech-tunnel program: login, the tunnel runner
// and background services.
package client

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/client/service"
	"github.com/pantech-dynamics/pantech-tunnel/internal/protocol"
	"github.com/pantech-dynamics/pantech-tunnel/internal/version"
)

// Env is what the program reads from its surroundings, so tests can
// drive it.
type Env struct {
	Stdout, Stderr io.Writer
	Stdin          io.Reader
	Getenv         func(string) string
	// Transport is the HTTP transport to the API (nil: the default).
	Transport http.RoundTripper
	Hostname  func() (string, error)
	// Executable is the program's own path (service install).
	Executable func() (string, error)
}

// DefaultEnv is the real process environment.
func DefaultEnv() Env {
	return Env{Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin, Getenv: os.Getenv, Hostname: os.Hostname, Executable: os.Executable}
}

const usage = `pantech-tunnel shares a service on this machine at a public HTTPS address.

Usage:
  pantech-tunnel login --code XXXXX-XXXXX     enrol with a one-time code from the Pantech console
  pantech-tunnel login --credential -         use a credential created in the console, read from stdin
  pantech-tunnel login --api-key              create a credential with PANTECH_API_KEY (or one read from stdin)
  pantech-tunnel http <port|host:port> [--name NAME] [--host-header rewrite|preserve]
  pantech-tunnel list                         your organization's tunnels
  pantech-tunnel whoami                       the organization and credential in use
  pantech-tunnel service install <port|host:port> --name NAME [--system --user USER]
  pantech-tunnel service uninstall|status --name NAME [--system]
  pantech-tunnel logout                       forget the stored credential
  pantech-tunnel version

Global options (before the command):
  --api URL                the Pantech API (default https://api.pantechdynamics.com, or PANTECH_API_URL)
  --credential-file PATH   where the credential is kept
  --debug                  show the transport's own warnings
`

type app struct {
	env      Env
	api      string
	credFile string
	edgeCA   string
	debug    bool
	// credExplicit is set when --credential-file was given.
	credExplicit bool
}

// Main runs the program and returns its exit code.
func Main(ctx context.Context, args []string, env Env) int {
	a := &app{env: env}
	fs := flag.NewFlagSet("pantech-tunnel", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&a.api, "api", "", "")
	fs.StringVar(&a.credFile, "credential-file", "", "")
	fs.StringVar(&a.edgeCA, "edge-ca-file", "", "")
	fs.BoolVar(&a.debug, "debug", false, "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(env.Stderr, err)
		fmt.Fprint(env.Stderr, usage)
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(env.Stderr, usage)
		return 2
	}
	a.credExplicit = a.credFile != ""
	if a.credFile == "" {
		p, err := DefaultCredentialPath()
		if err != nil {
			fmt.Fprintln(env.Stderr, err)
			return 1
		}
		a.credFile = p
	}
	var err error
	switch rest[0] {
	case "login":
		err = a.login(ctx, rest[1:])
	case "logout":
		err = a.logout()
	case "whoami":
		err = a.whoami(ctx)
	case "list", "ls":
		err = a.list(ctx)
	case "http":
		err = a.http(ctx, rest[1:])
	case "service":
		err = a.service(ctx, rest[1:])
	case "version", "--version", "-v":
		fmt.Fprintln(env.Stdout, "pantech-tunnel", version.Version)
	case "help", "--help", "-h":
		fmt.Fprint(env.Stdout, usage)
	default:
		fmt.Fprintf(env.Stderr, "unknown command %q\n\n%s", rest[0], usage)
		return 2
	}
	if err != nil {
		var u usageError
		if errors.As(err, &u) {
			fmt.Fprintln(env.Stderr, err)
			return 2
		}
		fmt.Fprintln(env.Stderr, "Error:", err)
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

func (a *app) baseURL(stored *Stored) (*url.URL, error) {
	raw := a.api
	if raw == "" {
		raw = a.env.Getenv("PANTECH_API_URL")
	}
	if raw == "" && stored != nil {
		raw = stored.APIURL
	}
	if raw == "" {
		raw = protocol.DefaultAPIURL
	}
	return apiclient.ValidateBaseURL(raw)
}

// parseInterspersed parses flags that may come before or after
// positional arguments.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError{err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if rest[0] == "--" {
			return append(positional, rest[1:]...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

func (a *app) login(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	code := fs.String("code", "", "")
	credential := fs.String("credential", "", "")
	useKey := fs.Bool("api-key", false, "")
	name := fs.String("name", "", "")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	set := 0
	for _, b := range []bool{*code != "", *credential != "", *useKey} {
		if b {
			set++
		}
	}
	if set != 1 {
		return usageError{"login needs exactly one of --code, --credential or --api-key"}
	}
	base, err := a.baseURL(nil)
	if err != nil {
		return err
	}
	device := *name
	if device == "" {
		if h, err := a.env.Hostname(); err == nil {
			device = trimTo(h, 64)
		}
	}
	var secret string
	var me apiwire.Me
	switch {
	case *code != "":
		resp, err := NewAPI(base, "", a.env.Transport).Enroll(ctx, *code, device)
		if err != nil {
			return explain(err)
		}
		secret, me = resp.Credential, resp.Me
	case *credential == "-":
		fmt.Fprint(a.env.Stderr, "Tunnel credential: ")
		line, _ := bufio.NewReader(a.env.Stdin).ReadString('\n')
		secret = strings.TrimSpace(line)
	case *credential != "":
		// A secret on the command line is kept in shell history and shown
		// to other local users in the process list.
		fmt.Fprintln(a.env.Stderr, "Warning: a credential on the command line can end up in your shell history and the process list. "+
			"Next time pipe it in: pantech-tunnel login --credential - < file")
		secret = strings.TrimSpace(*credential)
	default:
		key := strings.TrimSpace(a.env.Getenv("PANTECH_API_KEY"))
		if key == "" {
			fmt.Fprint(a.env.Stderr, "Pantech API key: ")
			line, _ := bufio.NewReader(a.env.Stdin).ReadString('\n')
			key = strings.TrimSpace(line)
		}
		if key == "" {
			return usageError{"no API key: set PANTECH_API_KEY or type one"}
		}
		credName := device
		if credName == "" {
			credName = "pantech-tunnel"
		}
		secret, err = CreateCredentialWithAPIKey(ctx, base, key, credName, a.env.Transport)
		if err != nil {
			return explain(err)
		}
	}
	if !strings.HasPrefix(secret, protocol.CredentialPrefix) {
		return errors.New("that is not a tunnel credential (it should start with ptc_)")
	}
	if me.CredentialID == "" {
		me, err = NewAPI(base, secret, a.env.Transport).Me(ctx)
		if err != nil {
			return explain(err)
		}
	}
	stored := &Stored{APIURL: base.String(), Credential: secret, CredentialID: me.CredentialID,
		OrganizationID: me.OrganizationID, OrganizationName: me.OrganizationName, Domain: me.Domain}
	if old, err := Load(a.credFile); err == nil && old.OrganizationID == me.OrganizationID {
		stored.DefaultTunnel = old.DefaultTunnel
	}
	if err := Save(a.credFile, stored); err != nil {
		return fmt.Errorf("saving the credential: %w", err)
	}
	fmt.Fprintf(a.env.Stdout, "Logged in to %s with credential %q (%s).\nThe credential is saved in %s, readable only by you.\n",
		me.OrganizationName, me.CredentialName, me.CredentialID, a.credFile)
	return nil
}

func (a *app) logout() error {
	if err := Remove(a.credFile); err != nil {
		return err
	}
	fmt.Fprintln(a.env.Stdout, "Logged out. The credential still works until it is revoked in the Pantech console.")
	return nil
}

func (a *app) session(ctx context.Context) (*Stored, *API, apiwire.Me, error) {
	stored, err := Load(a.credFile)
	if err != nil {
		return nil, nil, apiwire.Me{}, err
	}
	base, err := a.baseURL(stored)
	if err != nil {
		return nil, nil, apiwire.Me{}, err
	}
	api := NewAPI(base, stored.Credential, a.env.Transport)
	me, err := api.Me(ctx)
	if err != nil {
		return nil, nil, apiwire.Me{}, explain(err)
	}
	return stored, api, me, nil
}

func (a *app) whoami(ctx context.Context) error {
	_, _, me, err := a.session(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.env.Stdout, "Organization  %s (%s)\nCredential    %s (%s)\nDomain        %s\n", me.OrganizationName, me.OrganizationID, me.CredentialName, me.CredentialID, me.Domain)
	for _, e := range me.Edges {
		fmt.Fprintf(a.env.Stdout, "Edge          %s\n", e.Address)
	}
	return nil
}

func (a *app) list(ctx context.Context) error {
	_, api, _, err := a.session(ctx)
	if err != nil {
		return err
	}
	tunnels, err := api.Tunnels(ctx)
	if err != nil {
		return explain(err)
	}
	if len(tunnels) == 0 {
		fmt.Fprintln(a.env.Stdout, "No tunnels yet. Start one with: pantech-tunnel http 3000")
		return nil
	}
	tw := tabwriter.NewWriter(a.env.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tURL\tLAST SEEN")
	for _, t := range tunnels {
		seen := "-"
		if t.LastSeenAt != nil {
			seen = t.LastSeenAt.Local().Format(time.DateTime)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.Name, t.Status, t.URL, seen)
	}
	return tw.Flush()
}

type httpOptions struct {
	name, hostHeader, target string
}

func parseHTTPArgs(args []string) (httpOptions, error) {
	fs := flag.NewFlagSet("http", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o httpOptions
	fs.StringVar(&o.name, "name", "", "")
	fs.StringVar(&o.hostHeader, "host-header", HostHeaderRewrite, "")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return o, err
	}
	if len(pos) != 1 {
		return o, usageError{"usage: pantech-tunnel http <port|host:port> [--name NAME] [--host-header rewrite|preserve]"}
	}
	o.target = pos[0]
	if o.hostHeader != HostHeaderRewrite && o.hostHeader != HostHeaderPreserve {
		return o, usageError{"--host-header must be rewrite or preserve"}
	}
	if o.name != "" {
		if err := ValidateTunnelName(o.name); err != nil {
			return o, usageError{err.Error()}
		}
	}
	return o, nil
}

func (a *app) http(ctx context.Context, args []string) error {
	o, err := parseHTTPArgs(args)
	if err != nil {
		return err
	}
	host, port, err := ParseTarget(o.target)
	if err != nil {
		return usageError{err.Error()}
	}
	stored, api, me, err := a.session(ctx)
	if err != nil {
		return err
	}
	tunnel, err := a.pickTunnel(ctx, api, stored, o.name)
	if err != nil {
		return err
	}
	if tunnel.Status == "taken_down" {
		reason := "it was taken down by Pantech"
		if tunnel.TakedownReason != nil && *tunnel.TakedownReason != "" {
			reason += ": " + *tunnel.TakedownReason
		}
		return fmt.Errorf("tunnel %s cannot be used: %s", tunnel.Name, reason)
	}
	cfg := RunConfig{
		Credential: stored.Credential, Edges: me.Edges, Tunnel: tunnel, LocalHost: host, LocalPort: port,
		HostHeader: o.hostHeader, EdgeCAFile: a.edgeCA, Out: a.env.Stdout,
	}
	if a.debug {
		cfg.FRPLog = a.env.Stderr
	}
	fmt.Fprintf(a.env.Stdout, "Pantech Tunnel %s  (organization %s, Ctrl+C to stop)\n", version.Version, me.OrganizationName)
	err = Run(ctx, cfg)
	var refused *ErrRefused
	if errors.As(err, &refused) {
		return fmt.Errorf("the edge refused this client: %s", refused.Reason)
	}
	return err
}

// pickTunnel finds the named tunnel, or reserves it; with no name it
// reuses this machine's default tunnel or reserves a random one.
func (a *app) pickTunnel(ctx context.Context, api *API, stored *Stored, name string) (apiwire.Tunnel, error) {
	want := name
	if want == "" {
		want = stored.DefaultTunnel
	}
	if want != "" {
		tunnels, err := api.Tunnels(ctx)
		if err != nil {
			return apiwire.Tunnel{}, explain(err)
		}
		for _, t := range tunnels {
			if t.Name == want {
				return t, nil
			}
		}
		if name == "" {
			want = "" // the default was deleted: reserve a new one
		}
	}
	t, err := api.CreateTunnel(ctx, want)
	if err != nil {
		return apiwire.Tunnel{}, explain(err)
	}
	fmt.Fprintf(a.env.Stdout, "Reserved tunnel %s (%s)\n", t.Name, t.URL)
	if name == "" {
		stored.DefaultTunnel = t.Name
		if err := Save(a.credFile, stored); err != nil {
			fmt.Fprintln(a.env.Stderr, "Warning: could not remember the default tunnel:", err)
		}
	}
	return t, nil
}

func (a *app) service(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageError{"usage: pantech-tunnel service install|uninstall|status|run ..."}
	}
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	name := fs.String("name", "", "")
	hostHeader := fs.String("host-header", HostHeaderRewrite, "")
	system := fs.Bool("system", false, "")
	user := fs.String("user", "", "")
	credFile := fs.String("credential-file", "", "")
	switch args[0] {
	case "run":
		// The Windows service manager starts: service run --name N --credential-file F -- http …
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return err
		}
		if *credFile != "" {
			a.credFile = *credFile
		}
		return service.RunAsService(*name, func(stop <-chan struct{}) error {
			runCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			go func() { <-stop; cancel() }()
			if len(pos) == 0 || pos[0] != "http" {
				return usageError{"service run needs an http command"}
			}
			return a.http(runCtx, pos[1:])
		})
	case "install":
		pos, err := parseInterspersed(fs, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 || *name == "" {
			return usageError{"usage: pantech-tunnel service install <port|host:port> --name NAME [--host-header rewrite|preserve] [--system --user USER]"}
		}
		if err := ValidateTunnelName(*name); err != nil {
			return usageError{err.Error()}
		}
		if _, _, err := ParseTarget(pos[0]); err != nil {
			return usageError{err.Error()}
		}
		if *system != (*user != "") {
			return usageError{"--system needs --user USER (the account the tunnel runs as), and --user needs --system"}
		}
		if *system && !a.credExplicit && *credFile == "" {
			// Under sudo the default path is root's: a system service runs as
			// --user, so it uses that account's credential.
			p, err := credentialPathFor(*user)
			if err != nil {
				return err
			}
			a.credFile = p
		} else if *credFile != "" {
			a.credFile = *credFile
		}
		if _, err := Load(a.credFile); err != nil {
			return err
		}
		exe, err := a.env.Executable()
		if err != nil {
			return err
		}
		exe, _ = filepath.Abs(exe)
		cred, _ := filepath.Abs(a.credFile)
		spec := service.Spec{Name: *name, Executable: exe, CredentialFile: cred, User: *user,
			Args: []string{"http", pos[0], "--name", *name, "--host-header", *hostHeader}}
		path, err := service.Install(spec)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.env.Stdout, "Installed and started the service for tunnel %s (%s).\n", *name, path)
		return nil
	case "uninstall", "status":
		if _, err := parseInterspersed(fs, args[1:]); err != nil {
			return err
		}
		if *name == "" {
			return usageError{"--name is required"}
		}
		if args[0] == "uninstall" {
			if err := service.Uninstall(*name, *system); err != nil {
				return err
			}
			fmt.Fprintf(a.env.Stdout, "Removed the service for tunnel %s.\n", *name)
			return nil
		}
		out, err := service.Status(*name, *system)
		fmt.Fprintln(a.env.Stdout, out)
		return err
	}
	return usageError{"usage: pantech-tunnel service install|uninstall|status ..."}
}

// explain turns API problems into sentences for the terminal.
func explain(err error) error {
	p, ok := apiclient.AsProblem(err)
	if !ok {
		return err
	}
	switch p.Code {
	case "TUNNEL_CREDENTIAL_INVALID":
		return errors.New("this credential is not valid (revoked, or never enrolled). Log in again: pantech-tunnel login")
	}
	return p
}

// credentialPathFor is the default credential path of another account, by
// its home folder.
func credentialPathFor(account string) (string, error) {
	u, err := user.Lookup(account)
	if err != nil {
		return "", fmt.Errorf("finding the account %s: %w", account, err)
	}
	if u.HomeDir == "" {
		return "", fmt.Errorf("the account %s has no home folder; pass --credential-file", account)
	}
	return filepath.Join(u.HomeDir, ".config", "pantech-tunnel", "credential.json"), nil
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
