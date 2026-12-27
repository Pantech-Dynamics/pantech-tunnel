package edge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pantech-dynamics/pantech-tunnel/internal/apiclient"
	"github.com/pantech-dynamics/pantech-tunnel/internal/apiwire"
	"github.com/pantech-dynamics/pantech-tunnel/internal/version"
)

const pendingReportFile = "pending-report.json"

// Reporter sends the edge's report every interval. A report is frozen
// once built: it is resent unchanged (same boot id, sequence and usage)
// until the API answers, and only then is its usage forgotten. Traffic in
// the meantime waits in the counters for the next report. The frozen
// report is kept on disk, so a restart resends it rather than losing it.
type Reporter struct {
	cp       ControlPlane
	reg      *Registry
	counters *Counters
	stateDir string
	log      *slog.Logger
	now      func() time.Time

	mu          sync.Mutex
	bootID      string
	sequence    int64
	pending     *apiwire.ReportRequest
	lastOK      time.Time
	failures    int64
	sent        int64
	disconnects int64
}

// NewReporter returns a reporter with a fresh boot id, and resumes a
// report a previous run left unsent.
func NewReporter(cp ControlPlane, reg *Registry, counters *Counters, stateDir string, log *slog.Logger) (*Reporter, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	r := &Reporter{cp: cp, reg: reg, counters: counters, stateDir: stateDir, log: log, now: time.Now, bootID: hex.EncodeToString(b)}
	if data, err := os.ReadFile(filepath.Join(stateDir, pendingReportFile)); err == nil {
		var p apiwire.ReportRequest
		if json.Unmarshal(data, &p) == nil && p.BootID != "" && p.Sequence > 0 {
			r.pending = &p
			log.Info("resending a report left by the previous run", "boot_id", p.BootID, "sequence", p.Sequence, "usage_entries", len(p.Usage))
		}
	}
	return r, nil
}

// Run reports every interval until ctx ends.
func (r *Reporter) Run(ctx context.Context, interval func() time.Duration) {
	for {
		r.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval()):
		}
	}
}

// Once sends one report: the frozen one if there is one, else a new one.
func (r *Reporter) Once(ctx context.Context) error {
	r.mu.Lock()
	if r.pending == nil {
		usage, through := r.counters.Take()
		r.sequence++
		r.pending = &apiwire.ReportRequest{
			BootID: r.bootID, Sequence: r.sequence, EdgeVersion: version.Version,
			UsageThrough: through, Sessions: r.reg.Sessions(), Usage: usage,
		}
		r.persistLocked()
	}
	req := *r.pending
	r.mu.Unlock()

	resp, err := r.cp.Report(ctx, req)
	if err != nil {
		r.mu.Lock()
		r.failures++
		r.mu.Unlock()
		if p, ok := apiclient.AsProblem(err); ok && p.Status == 422 {
			// A report the API cannot apply will never be applied: drop it
			// rather than block every report after it.
			r.log.Error("report refused as malformed; its traffic is dropped", "sequence", req.Sequence, "code", p.Code)
			r.clearPending()
			return err
		}
		r.log.Warn("report not delivered; it will be resent", "sequence", req.Sequence, "error", err)
		return err
	}
	r.clearPending()
	r.mu.Lock()
	r.lastOK = r.now()
	r.sent++
	r.mu.Unlock()
	for _, d := range resp.Disconnect {
		if r.reg.Disconnect(d.RunID) {
			r.mu.Lock()
			r.disconnects++
			r.mu.Unlock()
			r.log.Info("session ended by the API", "run_id", d.RunID, "tunnel_id", d.TunnelID, "reason", d.Reason)
		}
	}
	return nil
}

func (r *Reporter) clearPending() {
	r.mu.Lock()
	r.pending = nil
	r.mu.Unlock()
	_ = os.Remove(filepath.Join(r.stateDir, pendingReportFile))
}

func (r *Reporter) persistLocked() {
	data, err := json.Marshal(r.pending)
	if err != nil {
		return
	}
	if err := writeFileAtomic(filepath.Join(r.stateDir, pendingReportFile), data, 0o600); err != nil {
		r.log.Warn("could not keep the report on disk", "error", err)
	}
}

// Stats is what the metrics endpoint shows.
type ReporterStats struct {
	LastOK                      time.Time
	Sent, Failures, Disconnects int64
	Pending                     bool
}

// Stats returns the reporter's counters.
func (r *Reporter) Stats() ReporterStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return ReporterStats{LastOK: r.lastOK, Sent: r.sent, Failures: r.failures, Disconnects: r.disconnects, Pending: r.pending != nil}
}
