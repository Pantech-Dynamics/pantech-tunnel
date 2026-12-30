package edge

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
)

// pageStyle is the one inline style of every edge page; the Content
// Security Policy allows exactly it, by hash. It follows the Pantech console:
// light by default, dark when the visitor's system is dark, Orbit blue
// accents, and no web fonts or images to load.
const pageStyle = `:root{color-scheme:light dark;--canvas:#f5f4f1;--card:#fff;--ink:#0a0c10;--muted:#515a66;--line:#e1e0dd;--code:#efeeea;` +
	`--orbit:#1e56ff;--link:#1e56ff;--warn-bg:#fff6e0;--warn:#956321;--err-bg:#ffe9ed;--err:#95122b;--ok:#1f8a5b}` +
	`@media (prefers-color-scheme:dark){:root{--canvas:#0c0c0d;--card:#141415;--ink:#eceae5;--muted:#9c9ca1;--line:#262628;--code:#1c1c1e;` +
	`--link:#5b86ff;--warn-bg:#38290d;--warn:#e8b45c;--err-bg:#3a1520;--err:#ff8fa3}}` +
	`*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}` +
	`body{margin:0;min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:32px 20px;` +
	`background:var(--canvas);color:var(--ink);font:15px/1.6 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased}` +
	`.brand{display:flex;align-items:center;gap:10px;margin:0 0 20px;font-weight:600;font-size:15px;letter-spacing:-.01em}` +
	`.brand svg{flex:none}.brand b{font-weight:600}.brand span{color:var(--muted);font-weight:500}` +
	`main{width:100%;max-width:520px;background:var(--card);border:1px solid var(--line);border-radius:16px;padding:32px;box-shadow:0 1px 2px rgb(0 0 0/.04)}` +
	`.pill{display:inline-flex;align-items:center;gap:8px;font-size:12px;font-weight:600;letter-spacing:.04em;text-transform:uppercase;` +
	`padding:4px 10px;border-radius:999px;background:var(--code);color:var(--muted)}` +
	`.pill::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}` +
	`.pill.warn{background:var(--warn-bg);color:var(--warn)}.pill.err{background:var(--err-bg);color:var(--err)}` +
	`h1{font-size:22px;line-height:1.25;letter-spacing:-.02em;font-weight:600;margin:16px 0 12px}` +
	`p{margin:0 0 12px;color:var(--muted)}p:last-child{margin-bottom:0}` +
	`code{font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--ink);background:var(--code);padding:2px 6px;border-radius:6px;overflow-wrap:anywhere}` +
	`.warn-text{color:var(--warn)}` +
	`form{margin:20px 0 0}button{font:inherit;font-weight:600;height:40px;padding:0 18px;border:0;border-radius:10px;background:var(--orbit);color:#fff;cursor:pointer}` +
	`button:hover{filter:brightness(1.1)}button:focus-visible,a:focus-visible{outline:2px solid var(--link);outline-offset:3px;border-radius:6px}` +
	`a{color:var(--link);text-underline-offset:3px}` +
	`footer{width:100%;max-width:520px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px 16px;margin:16px 0 0;padding:0 4px;font-size:13px;color:var(--muted)}`

var pageCSP = func() string {
	sum := sha256.Sum256([]byte(pageStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
}()

// logo is the Pantech Orbit mark, inline so the page loads nothing else.
const logo = `<svg width="22" height="20" viewBox="0 0 22 20" fill="none" aria-hidden="true">` +
	`<path d="M11.46 16.2984C12.7636 16.2984 13.8203 15.2416 13.8203 13.938C13.8203 12.6344 12.7636 11.5776 11.46 11.5776C10.1564 11.5776 9.09961 12.6344 9.09961 13.938C9.09961 15.2416 10.1564 16.2984 11.46 16.2984Z" fill="currentColor"/>` +
	`<g stroke="currentColor" stroke-width="1.77028" stroke-linecap="round">` +
	`<path d="M14.41 19.0484C15.307 18.5304 16.052 17.7855 16.5699 16.8885C17.0878 15.9914 17.3604 14.9738 17.3604 13.938C17.3604 12.9022 17.0878 11.8846 16.5699 10.9876C16.052 10.0905 15.307 9.34558 14.41 8.82767C13.5129 8.30975 12.4954 8.03709 11.4595 8.03709C10.4237 8.03708 9.40613 8.30974 8.50907 8.82765C7.61202 9.34556 6.8671 10.0905 6.34918 10.9875C5.83126 11.8846 5.5586 12.9022 5.55859 13.938"/>` +
	`<path d="M20.8496 14.9249C21.0936 12.6045 20.4697 10.276 19.0983 8.38834C17.7269 6.50073 15.7051 5.18777 13.4229 4.70267C11.1407 4.21756 8.7597 4.59468 6.7391 5.7613C4.7185 6.92791 3.20143 8.80138 2.48047 11.0204"/>` +
	`<path d="M20.1464 4.29044C18.7944 3.0731 17.2017 2.15351 15.4714 1.59131C13.7412 1.02912 11.9121 0.836872 10.1027 1.02704C8.29341 1.21721 6.54426 1.78554 4.96871 2.69519C3.39315 3.60483 2.02638 4.83548 0.957031 6.30732"/></g></svg>`

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>{{.Title}} · Pantech Tunnel</title><style>{{.Style}}</style></head>
<body><div class="brand">{{.Logo}}<b>Pantech <span>Tunnel</span></b></div>
<main><span class="pill{{if .Tone}} {{.Tone}}{{end}}">{{.Label}}</span><h1>{{.Title}}</h1>{{range .Paragraphs}}<p>{{.}}</p>{{end}}
{{if .Continue}}<form method="post" action="{{.Action}}"><input type="hidden" name="to" value="{{.To}}"><button type="submit">Visit site</button></form>{{end}}</main>
<footer><span>Served by Pantech Tunnel</span><a href="https://pfargotunnel.com/abuse/" rel="noopener noreferrer">Report abuse</a></footer></body></html>`))

type page struct {
	Label      string // the short status in the pill
	Tone       string // "", "warn" or "err"
	Title      string
	Paragraphs []template.HTML
	Continue   bool
	Action     string
	To         string
	Style      template.CSS
	Logo       template.HTML
}

// writePage answers with one of the edge's own pages, with headers that
// keep it from being framed, sniffed or leaking the address it was on.
func writePage(w http.ResponseWriter, status int, p page) {
	p.Style = template.CSS(pageStyle)
	p.Logo = template.HTML(logo)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", pageCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = pageTemplate.Execute(w, p)
}

func offlinePage(w http.ResponseWriter, host string) {
	writePage(w, http.StatusNotFound, page{
		Label: "Offline",
		Title: "This tunnel is offline",
		Paragraphs: []template.HTML{
			template.HTML(fmt.Sprintf("Nothing is connected to <code>%s</code> right now.", template.HTMLEscapeString(host))),
			"If this is your tunnel, start it again with <code>pantech-tunnel http &lt;port&gt;</code>.",
		},
	})
}

func unreachablePage(w http.ResponseWriter) {
	writePage(w, http.StatusBadGateway, page{
		Label:      "No answer",
		Tone:       "err",
		Title:      "The tunnel's service did not answer",
		Paragraphs: []template.HTML{"The tunnel is connected, but the service behind it did not answer. Try again in a moment."},
	})
}

func tooManyPage(w http.ResponseWriter, retryAfterSeconds int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	writePage(w, http.StatusTooManyRequests, page{
		Label:      "Rate limited",
		Tone:       "warn",
		Title:      "Too many requests",
		Paragraphs: []template.HTML{"This tunnel is receiving more requests than it allows. Wait a moment, then try again."},
	})
}

func busyPage(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writePage(w, http.StatusServiceUnavailable, page{
		Label:      "Busy",
		Tone:       "warn",
		Title:      "This tunnel is busy",
		Paragraphs: []template.HTML{"This tunnel has too many connections open. Try again in a moment."},
	})
}

func interstitialPage(w http.ResponseWriter, host, to string) {
	writePage(w, http.StatusOK, page{
		Label: "Before you continue",
		Tone:  "warn",
		Title: "You are about to visit a site served through Pantech Tunnel",
		Paragraphs: []template.HTML{
			template.HTML(fmt.Sprintf("<code>%s</code> is a service running on someone's own computer, reachable through Pantech Tunnel.", template.HTMLEscapeString(host))),
			`<span class="warn-text">Do not enter passwords, card details or other personal information unless you know and trust whoever runs this site.</span> Pantech does not run or check the content of tunnels.`,
		},
		Continue: true,
		Action:   continuePath,
		To:       to,
	})
}
