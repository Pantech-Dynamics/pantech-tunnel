package edge

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
)

type fakeCP struct {
	mu        sync.Mutex
	reports   []apiwire.ReportRequest
	fail      int
	malformed bool
	resp      apiwire.ReportResponse
	login     func(apiwire.LoginRequest) (apiwire.LoginResponse, error)
	authorize func(apiwire.AuthorizeProxyRequest) (apiwire.AuthorizeProxyResponse, error)
}

func (f *fakeCP) Login(_ context.Context, r apiwire.LoginRequest) (apiwire.LoginResponse, error) {
	return f.login(r)
}
func (f *fakeCP) Authorize(_ context.Context, r apiwire.AuthorizeProxyRequest) (apiwire.AuthorizeProxyResponse, error) {
	return f.authorize(r)
}
func (f *fakeCP) Certificates(context.Context, string) (apiwire.CertificatesResponse, bool, error) {
	return apiwire.CertificatesResponse{}, false, nil
}
func (f *fakeCP) Report(_ context.Context, r apiwire.ReportRequest) (apiwire.ReportResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reports = append(f.reports, r)
	if f.malformed {
		return apiwire.ReportResponse{}, &apiclient.Problem{Status: 422, Code: "VALIDATION_FAILED"}
	}
	if f.fail > 0 {
		f.fail--
		return apiwire.ReportResponse{}, errors.New("network down")
	}
	return f.resp, nil
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestReporterResendsUntilAcknowledged(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cp := &fakeCP{fail: 2}
	reg := NewRegistry("pfargotunnel.com", nil)
	c := NewCounters(nil)
	r, err := NewReporter(cp, reg, c, dir, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	c.AddOut("tun_1", 1000)
	ctx := context.Background()
	_ = r.Once(ctx) // fails
	c.AddOut("tun_1", 5)
	_ = r.Once(ctx) // fails: the same report again
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if len(cp.reports) != 3 {
		t.Fatalf("%d sends", len(cp.reports))
	}
	for _, rep := range cp.reports {
		if rep.Sequence != 1 || rep.BootID != cp.reports[0].BootID || len(rep.Usage) != 1 || rep.Usage[0].BytesOut != 1000 {
			t.Fatalf("a resent report changed: %+v", rep)
		}
	}
	// The 5 bytes counted meanwhile go in the next report, sequence 2.
	_ = r.Once(ctx)
	last := cp.reports[3]
	if last.Sequence != 2 || len(last.Usage) != 1 || last.Usage[0].BytesOut != 5 {
		t.Fatalf("next report %+v", last)
	}
	if st := r.Stats(); st.Sent != 2 || st.Failures != 2 || st.Pending {
		t.Fatalf("stats %+v", st)
	}
}

func TestReporterSurvivesRestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cp := &fakeCP{fail: 1}
	c := NewCounters(nil)
	r1, _ := NewReporter(cp, NewRegistry("d.com", nil), c, dir, quietLog())
	c.AddIn("tun_1", 42)
	_ = r1.Once(context.Background())
	// A new process resends the frozen report under its old boot id.
	r2, _ := NewReporter(cp, NewRegistry("d.com", nil), NewCounters(nil), dir, quietLog())
	if err := r2.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cp.reports[1].BootID != cp.reports[0].BootID || cp.reports[1].Usage[0].BytesIn != 42 {
		t.Fatalf("restart did not resend: %+v", cp.reports[1])
	}
}

func TestReporterDropsMalformed(t *testing.T) {
	t.Parallel()
	cp := &fakeCP{malformed: true}
	r, _ := NewReporter(cp, NewRegistry("d.com", nil), NewCounters(nil), t.TempDir(), quietLog())
	_ = r.Once(context.Background())
	if r.Stats().Pending {
		t.Fatal("a report the API cannot apply blocks the rest")
	}
}

func TestReporterDisconnects(t *testing.T) {
	t.Parallel()
	reg := NewRegistry("pfargotunnel.com", nil)
	cc := &closeCounter{}
	reg.AddHop("h", "203.0.113.9:1", cc)
	reg.Login(LoginInfo{RunID: "run1", Hop: "h"})
	reg.OpenProxy("run1", "myapp", apiwire.AuthorizeProxyResponse{TunnelID: "tun_1", Hostnames: []string{"myapp.pfargotunnel.com"}})
	cp := &fakeCP{resp: apiwire.ReportResponse{Disconnect: []apiwire.Disconnect{{RunID: "run1", TunnelID: "tun_1", Reason: "taken_down"}, {RunID: "unknown", Reason: "deleted"}}}}
	r, _ := NewReporter(cp, reg, NewCounters(nil), t.TempDir(), quietLog())
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Lookup("myapp.pfargotunnel.com"); ok || cc.n != 1 || r.Stats().Disconnects != 1 {
		t.Fatalf("disconnect not applied: closes=%d stats=%+v", cc.n, r.Stats())
	}
	_ = time.Second
}
