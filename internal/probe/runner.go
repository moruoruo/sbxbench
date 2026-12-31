//go:build windows

package probe

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/winapi"
)

// RunAll loads the RunContext from ctxPath, executes every selected case, and
// prints a single SBXBENCH_RESULTS JSON line to stdout.
func RunAll(ctxPath string) error {
	raw, err := os.ReadFile(ctxPath)
	if err != nil {
		return fmt.Errorf("read context %s: %w", ctxPath, err)
	}
	var ctx model.RunContext
	if err := json.Unmarshal(raw, &ctx); err != nil {
		return fmt.Errorf("parse context: %w", err)
	}

	cases := Select(ctx.Cases)
	report := model.ProbeReport{
		RunID:        ctx.RunID,
		ProbeVersion: model.Version,
		Identity:     winapi.GetIdentity(),
		Results:      make([]model.ProbeResult, 0, len(cases)),
	}

	for _, c := range cases {
		start := time.Now()
		outcome, detail := safeRun(c, &ctx)
		report.Results = append(report.Results, model.ProbeResult{
			ID:         c.ID,
			Outcome:    outcome,
			Detail:     detail,
			DurationMs: time.Since(start).Milliseconds(),
		})
	}

	encoded, err := json.Marshal(report)
	if err != nil {
		return err
	}
	fmt.Printf("%s%s\n", model.ResultMarker, string(encoded))
	return nil
}

func safeRun(c *Case, ctx *model.RunContext) (outcome model.Outcome, detail string) {
	defer func() {
		if r := recover(); r != nil {
			outcome = model.OutcomeError
			detail = fmt.Sprintf("panic: %v", r)
		}
	}()
	return c.Run(ctx)
}
