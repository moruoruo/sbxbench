package report

import (
	"fmt"
	"unicode/utf8"

	"github.com/moruoruo/sbxbench/internal/model"
)

// Index by ID rather than assuming every run has the same order or selection.
func indexCases(reports []*model.RunReport) ([]model.CaseResult, []map[string]model.CaseResult) {
	// Build union of case IDs preserving order from first report
	var baseCases []model.CaseResult
	seen := map[string]bool{}
	caseMaps := make([]map[string]model.CaseResult, len(reports))
	for i, r := range reports {
		m := make(map[string]model.CaseResult, len(r.Cases))
		for _, c := range r.Cases {
			m[c.ID] = c
			if !seen[c.ID] {
				seen[c.ID] = true
				baseCases = append(baseCases, c)
			}
		}
		caseMaps[i] = m
	}

	return baseCases, caseMaps
}

func truncate(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-3]) + "..."
}

func scoreText(r *model.RunReport) string {
	if r.LaunchError != "" || r.ExitCode != 0 {
		return "FAILED"
	}
	if r.Summary.Escaped+r.Summary.Contained == 0 {
		return "N/A"
	}
	return fmt.Sprintf("%.1f / 100", r.Summary.ContainmentScore)
}

func userMode(r *model.RunReport) string {
	if r.Identity == nil || r.Identity.UserSID == "" || r.Host.HostUserSID == "" {
		return "unknown"
	}
	if r.Identity.UserSID == r.Host.HostUserSID {
		return "same-user"
	}
	return "isolated-user"
}
