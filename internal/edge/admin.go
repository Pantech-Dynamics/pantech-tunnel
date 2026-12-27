package edge

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/version"
)

func (e *Edge) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, _ *http.Request) {
		ok, why := e.Ready()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !ok {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = w.Write([]byte(why + "\n"))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(e.metricsText(time.Now())))
	})
	return mux
}

// metricsText renders the Prometheus text exposition format.
func (e *Edge) metricsText(now time.Time) string {
	var b strings.Builder
	metric := func(name, typ, help string, value float64, labels string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n%s%s %g\n", name, help, name, typ, name, labels, value)
	}
	sessions, tunnels, hosts := e.reg.Counts()
	st := e.reporter.Stats()
	ready, _ := e.Ready()
	metric("pantech_tunnel_edge_build_info", "gauge", "Build version.", 1, fmt.Sprintf(`{version=%q}`, version.Version))
	metric("pantech_tunnel_edge_ready", "gauge", "1 when the edge serves.", boolFloat(ready), "")
	metric("pantech_tunnel_edge_sessions", "gauge", "Client sessions logged in.", float64(sessions), "")
	metric("pantech_tunnel_edge_tunnels", "gauge", "Tunnels open.", float64(tunnels), "")
	metric("pantech_tunnel_edge_hostnames", "gauge", "Host names routed.", float64(hosts), "")
	metric("pantech_tunnel_edge_requests_total", "counter", "Visitor requests forwarded.", float64(e.front.requests.Load()), "")
	metric("pantech_tunnel_edge_refused_total", "counter", "Visitor requests refused by a limit.", float64(e.front.refused.Load()), "")
	metric("pantech_tunnel_edge_reports_total", "counter", "Reports the API answered.", float64(st.Sent), "")
	metric("pantech_tunnel_edge_report_failures_total", "counter", "Report attempts that failed.", float64(st.Failures), "")
	metric("pantech_tunnel_edge_disconnects_total", "counter", "Sessions ended by the API.", float64(st.Disconnects), "")
	age := -1.0
	if !st.LastOK.IsZero() {
		age = now.Sub(st.LastOK).Seconds()
	}
	metric("pantech_tunnel_edge_last_report_age_seconds", "gauge", "Seconds since the last answered report (-1: none yet).", age, "")
	metric("pantech_tunnel_edge_certificates", "gauge", "Certificates loaded.", float64(e.certs.Count()), "")
	exp := -1.0
	if t := e.certs.EarliestExpiry(); !t.IsZero() {
		exp = t.Sub(now).Seconds()
	}
	metric("pantech_tunnel_edge_certificate_expiry_seconds", "gauge", "Seconds until the soonest certificate expires.", exp, "")
	metric("pantech_tunnel_edge_certificate_fetch_failures_total", "counter", "Certificate fetches that failed.", float64(e.certFails.Load()), "")
	metric("pantech_tunnel_edge_usage_pending", "gauge", "Tunnel-hours counted but not yet reported.", float64(e.counters.Pending()), "")
	return b.String()
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
