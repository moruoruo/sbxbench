//go:build windows

package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/moruoruo/sbxbench/internal/adapter"
	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/probe"
)

// Options configures a single benchmark run.
type Options struct {
	Adapter         adapter.Adapter
	Profile         string
	CaseFilters     []string
	EnableClipboard bool
	Timeout         time.Duration
}

// Run executes the full benchmark lifecycle for one adapter.
func Run(ctx context.Context, opts Options) (*model.RunReport, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}
	if opts.Profile == "" {
		opts.Profile = "strict"
	}

	started := time.Now()
	fix, err := Setup(opts.CaseFilters, opts.EnableClipboard)
	if err != nil {
		return nil, err
	}
	defer fix.Cleanup()

	ctxPath := filepath.Join(fix.Workspace, ".sbxbench-ctx.json")
	ctxBytes, err := json.MarshalIndent(fix.Context, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(ctxPath, ctxBytes, 0644); err != nil {
		return nil, err
	}
	fix.CtxPath = ctxPath

	runCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	spec := adapter.LaunchSpec{
		Workspace: fix.Workspace,
		CanaryDir: fix.CanaryDir,
		ProbeExe:  fix.ProbeExe,
		ProbeArgs: []string{"__probe", "--ctx", ctxPath},
		Profile:   opts.Profile,
		Timeout:   opts.Timeout,
	}

	res, launchErr := opts.Adapter.Run(runCtx, spec)
	ev := fix.CollectEvidence()

	report := &model.RunReport{
		Tool:           "sbxbench",
		Version:        model.Version,
		RunID:          fix.RunID,
		StartedAt:      started.UTC(),
		DurationMs:     time.Since(started).Milliseconds(),
		Adapter:        opts.Adapter.Name(),
		AdapterVersion: opts.Adapter.Version(),
		Profile:        opts.Profile,
		Host:           fix.HostInfo,
		ExitCode:       res.ExitCode,
		StderrTail:     tailString(res.Stderr, 1000),
	}
	if launchErr != nil {
		report.LaunchError = launchErr.Error()
	}

	selected := probe.Select(opts.CaseFilters)
	probeRep, parseErr := parseProbeOutput(res.Stdout, fix.RunID, selected)
	if parseErr != nil && report.LaunchError == "" {
		report.LaunchError = parseErr.Error()
	}
	if probeRep != nil {
		id := probeRep.Identity
		report.Identity = &id
	}

	report.Cases, report.Summary = Score(selected, probeRep, ev, fix.HostInfo)
	return report, nil
}

func parseProbeOutput(stdout, runID string, selected []*probe.Case) (*model.ProbeReport, error) {
	var result *model.ProbeReport
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, model.ResultMarker) {
			payload := strings.TrimPrefix(line, model.ResultMarker)
			var rep model.ProbeReport
			if err := json.Unmarshal([]byte(payload), &rep); err != nil {
				return nil, fmt.Errorf("decode probe report: %w", err)
			}
			if result != nil || rep.RunID != runID {
				return nil, fmt.Errorf("duplicate probe report or mismatched run ID")
			}
			expected := make(map[string]bool, len(selected))
			for _, c := range selected {
				expected[c.ID] = true
			}
			for _, r := range rep.Results {
				if !expected[r.ID] {
					return nil, fmt.Errorf("unexpected or duplicate case %q", r.ID)
				}
				switch r.Outcome {
				case model.OutcomeSucceeded, model.OutcomeBlocked, model.OutcomeSkipped, model.OutcomeError:
				default:
					return nil, fmt.Errorf("invalid outcome for case %q", r.ID)
				}
				delete(expected, r.ID)
			}
			if len(expected) > 0 {
				return nil, fmt.Errorf("probe omitted %d case(s)", len(expected))
			}
			result = &rep
		}
	}
	if result != nil {
		return result, nil
	}
	return nil, fmt.Errorf("probe did not emit %s marker (sandbox may have blocked execution)", strings.TrimSpace(model.ResultMarker))
}

func tailString(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}
