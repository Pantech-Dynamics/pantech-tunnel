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
// Security Policy allows exactly it, by hash.
const pageStyle = `body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f6f7f9;color:#1b1f24}` +
	`main{max-width:560px;margin:12vh auto;padding:32px;background:#fff;border:1px solid #e3e6ea;border-radius:12px}` +
	`h1{font-size:22px;margin:0 0 12px}p{margin:0 0 12px}code{background:#f0f2f5;padding:2px 6px;border-radius:4px;word-break:break-all}` +
	`.warn{color:#8a5300}button{font:inherit;padding:10px 18px;border:0;border-radius:8px;background:#1b5cff;color:#fff;cursor:pointer}` +
	`small{color:#5b6470}a{color:#1b5cff}`

var pageCSP = func() string {
	sum := sha256.Sum256([]byte(pageStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
}()

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>{{.Title}}</title><style>{{.Style}}</style></head>
<body><main><h1>{{.Title}}</h1>{{range .Paragraphs}}<p>{{.}}</p>{{end}}
{{if .Continue}}<form method="post" action="{{.Action}}"><input type="hidden" name="to" value="{{.To}}"><button type="submit">Visit site</button></form>
<p><small>Is this site pretending to be someone it is not? <a href="mailto:abuse@pantechdynamics.com?subject=Pantech%20Tunnel%20abuse%20report">Report abuse</a>.</small></p>{{end}}
<p><small>Served by Pantech Tunnel</small></p></main></body></html>`))

type page struct {
	Title      string
	Paragraphs []template.HTML
	Continue   bool
	Action     string
	To         string
	Style      template.CSS
}

// writePage answers with one of the edge's own pages, with headers that
// keep it from being framed, sniffed or leaking the address it was on.
func writePage(w http.ResponseWriter, status int, p page) {
	p.Style = template.CSS(pageStyle)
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
		Title: "This tunnel is offline",
		Paragraphs: []template.HTML{
			template.HTML(fmt.Sprintf("Nothing is connected to <code>%s</code> right now.", template.HTMLEscapeString(host))),
			"If this is your tunnel, start it again with <code>pantech-tunnel http &lt;port&gt;</code>.",
		},
	})
}

func unreachablePage(w http.ResponseWriter) {
	writePage(w, http.StatusBadGateway, page{
		Title:      "The tunnel's service did not answer",
		Paragraphs: []template.HTML{"The tunnel is connected, but the service behind it did not answer. Try again in a moment."},
	})
}

func tooManyPage(w http.ResponseWriter, retryAfterSeconds int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	writePage(w, http.StatusTooManyRequests, page{
		Title:      "Too many requests",
		Paragraphs: []template.HTML{"This tunnel is receiving more requests than it allows. Wait a moment, then try again."},
	})
}

func busyPage(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writePage(w, http.StatusServiceUnavailable, page{
		Title:      "This tunnel is busy",
		Paragraphs: []template.HTML{"This tunnel has too many connections open. Try again in a moment."},
	})
}

func interstitialPage(w http.ResponseWriter, host, to string) {
	writePage(w, http.StatusOK, page{
		Title: "You are about to visit a site served through Pantech Tunnel",
		Paragraphs: []template.HTML{
			template.HTML(fmt.Sprintf("<code>%s</code> is a service running on someone's own computer, reachable through Pantech Tunnel.", template.HTMLEscapeString(host))),
			`<span class="warn">Do not enter passwords, card details or other personal information unless you know and trust whoever runs this site.</span> Pantech does not run or check the content of tunnels.`,
		},
		Continue: true,
		Action:   continuePath,
		To:       to,
	})
}
