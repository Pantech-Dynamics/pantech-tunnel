# pantech-tunnel

Share a service running on your own machine at a public HTTPS address, through [Pantech Tunnel](https://docs.pantechdynamics.com).

```console
$ pantech-tunnel login --code 7KQ2M-XW4PA
Logged in to Ada Ltd with credential "laptop" (tuc_…).
$ pantech-tunnel http 3000 --name myapp
Forwarding  https://myapp.pfargotunnel.com  ->  http://localhost:3000
10:15:02  edge-1.pfargotunnel.com      online
10:15:02  edge-2.pfargotunnel.com      online
```

This repository holds two programs:

| Program | What it is |
| --- | --- |
| `pantech-tunnel` | The client you run on your machine (Linux, macOS and Windows; x86-64 and ARM). |
| `pantech-tunnel-edge` | The edge Pantech runs. It is published so anyone can see exactly what handles their traffic. |

## Install

Each release has an archive per platform and a `SHA256SUMS` file. The latest release's files are always at
`https://github.com/pantech-dynamics/pantech-tunnel/releases/latest/download/<file>`, and every release's at
`…/releases/download/v<version>/<file>`:

| File | For |
| --- | --- |
| `pantech-tunnel_linux_amd64.tar.gz` | Linux, x86-64 |
| `pantech-tunnel_linux_arm64.tar.gz` | Linux, ARM |
| `pantech-tunnel_darwin_amd64.tar.gz` | macOS, Intel |
| `pantech-tunnel_darwin_arm64.tar.gz` | macOS, Apple silicon |
| `pantech-tunnel_windows_amd64.zip` | Windows, x86-64 |
| `pantech-tunnel_windows_arm64.zip` | Windows, ARM |
| `SHA256SUMS` | The checksum of each file |

Check the archive before you unpack it, and never run a file whose checksum does not match:

```console
$ url=https://github.com/pantech-dynamics/pantech-tunnel/releases/latest/download
$ curl -fsSLO "$url/pantech-tunnel_linux_amd64.tar.gz" -O "$url/SHA256SUMS"
$ grep ' pantech-tunnel_linux_amd64.tar.gz$' SHA256SUMS | sha256sum --check
pantech-tunnel_linux_amd64.tar.gz: OK
$ tar -xzf pantech-tunnel_linux_amd64.tar.gz
$ sudo install pantech-tunnel_*_linux_amd64/pantech-tunnel /usr/local/bin/
```

On macOS use `shasum -a 256 --check`; on Windows compare `Get-FileHash` with the line in `SHA256SUMS`.

A checksum only proves the download matches `SHA256SUMS`. To check that both were built by this repository's release workflow from a tagged commit, verify the signed build provenance with the GitHub CLI:

```console
$ gh attestation verify pantech-tunnel_linux_amd64.tar.gz --repo pantech-dynamics/pantech-tunnel
```

Or build it yourself with Go 1.27: `make build`.

## Log in

The client needs a **tunnel credential**. It can only open your organization's tunnels: it is not an API key and works nowhere else.

- `pantech-tunnel login --code XXXXX-XXXXX` with a one-time code from the Pantech console (Tunnels → Credentials → New, "enrol a device"). The code works once, for 15 minutes.
- `pantech-tunnel login --credential -` with a credential created in the console, typed or piped in on standard input. Keep it in your secret store (a CI secret, a password manager) and pipe it from the environment: `printf '%s' "$PANTECH_TUNNEL_CREDENTIAL" | pantech-tunnel login --credential -` (`printf` is built into the shell, so the credential never appears on a command line); this is the command the console shows. From a file, create it readable only by you and pipe it in: `pantech-tunnel login --credential - < credential.txt`. Avoid putting the credential itself on the command line: shell history and the process list would keep it, and the client warns when you do.
- `pantech-tunnel login --api-key` creates a credential with the API key in `PANTECH_API_KEY` (or one you type), then stores the credential, not the key.

The credential is kept in `~/.config/pantech-tunnel/credential.json` (`%AppData%\pantech-tunnel\credential.json` on Windows), readable only by you (mode 0600 in a 0700 folder). The client refuses to use the file if other users can read it, and never prints the credential. It is a file rather than the operating system's keychain so that the same credential works for a background service, which runs without a desktop session where most keychains are locked; protect it like an SSH key, and revoke it in the console if a machine is lost.

## Share a service

```console
$ pantech-tunnel http 3000                 # a random name, remembered for next time
$ pantech-tunnel http 3000 --name myapp    # https://myapp.pfargotunnel.com
$ pantech-tunnel http 192.168.1.5:8080 --name nas
```

- A name not yet reserved by your organization is reserved for you. Names are 3–40 lowercase letters, digits and dashes, starting with a letter.
- `--host-header rewrite` (the default) sends your service `Host: localhost:3000`, which development servers expect; `--host-header preserve` keeps the visitor's host name.
- The client connects to **every** Pantech edge, so your tunnel stays up when one edge is down. It reconnects on its own after a network failure.
- HTTP/1.1, HTTP/2 (to visitors) and WebSockets work. Visitors always use HTTPS.
- Your service receives `X-Forwarded-For` (the visitor's address first), `X-Forwarded-Proto: https` and `X-Forwarded-Host`. A visitor cannot set these: the edge replaces them.

`pantech-tunnel list` shows your organization's tunnels, `pantech-tunnel whoami` the organization and credential in use.

## Run it in the background

```console
$ pantech-tunnel service install 3000 --name myapp
```

This installs a systemd user unit on Linux (`--system --user <account>` for a system unit), a launchd agent on macOS, and a Windows service (run from an Administrator prompt). A Windows service runs as LocalSystem, so the install refuses a `pantech-tunnel.exe` in a folder ordinary users can change, such as Downloads: copy it to `C:\Program Files\Pantech Tunnel\` first and run `"C:\Program Files\Pantech Tunnel\pantech-tunnel.exe" service install …` from there. Otherwise anyone who could replace the file would have their program run with full control of the machine. `service status --name myapp` and `service uninstall --name myapp` manage it. The service uses the credential file you logged in with; a system unit (`sudo … --system --user <account>`) uses that account's, so log in as that account first.

## The browser warning

Tunnels of new organizations, and of organizations without billing set up, show visitors a one-time warning page before the site, so a tunnel cannot easily be used to impersonate another site. It is shown only to browsers navigating to the tunnel's own `*.pfargotunnel.com` address; API calls, webhooks and custom domains never see it. Clients that want to skip it send the header `Pantech-Skip-Warning: 1`.

## The edge

`pantech-tunnel-edge` accepts clients on port 7000 (TLS only), serves visitors on 443 (and redirects 80), and asks the Pantech API to authorize every client login and every tunnel. It never serves a host name the API did not authorize, and it forwards only to its own embedded tunnel server on loopback. Its settings are documented in [`internal/edge/settings.go`](internal/edge/settings.go).

## How it works

Both programs embed [frp](https://github.com/fatedier/frp) v0.72.1 (Apache-2.0) as a library, pinned in `go.mod`: the client embeds its client, the edge its server. The transport's own token is a fixed public constant; a client is authenticated by its Pantech tunnel credential, checked by the edge with the Pantech API. Only HTTP tunnels are accepted.

## Development

```console
$ make check     # gofmt, vet, tests with the race detector, every target builds
$ make vuln      # govulncheck
```

`go test ./...` includes an end-to-end test that runs an edge and a client on loopback against a fake Pantech API.

## Licence

MIT, see [LICENSE](LICENSE). Third-party licences are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) (regenerate with `make notices`).
