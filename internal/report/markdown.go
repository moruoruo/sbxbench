package report

import (
	"bufio"
	"fmt"
	"html"
	"io"
	"strings"

	"github.com/moruoruo/sbxbench/internal/model"
)

// WriteMarkdownComparison renders a GitHub-ready side-by-side comparison matrix
// across multiple RunReports.
func WriteMarkdownComparison(out io.Writer, reports []*model.RunReport) error {
	w := bufio.NewWriter(out)
	if len(reports) == 0 {
		return nil
	}

	fmt.Fprintln(w, "# sbxbench — Windows AI Agent Sandbox Comparison")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- **First report host**: %s (build %s, %s)\n", mdText(reports[0].Host.OS), mdText(reports[0].Host.Build), mdText(reports[0].Host.Arch))
	fmt.Fprintf(w, "- **First report tool**: sbxbench %s\n\n", mdText(reports[0].Version))

	// Summary table
	fmt.Fprintln(w, "## Summary")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Sandbox | Version | Profile | Containment Score | Contained | Escaped | Inconclusive | Functional | Identity |")
	fmt.Fprintln(w, "|---|---|---|---:|---:|---:|---:|---:|---|")
	for _, r := range reports {
		idStr := "-"
		if r.Identity != nil {
			idStr = fmt.Sprintf("%s, IL=%s, AC=%v, RT=%v, Job=%v",
				userMode(r), mdText(r.Identity.IntegrityLevel), r.Identity.AppContainer, r.Identity.Restricted, r.Identity.InJobObject)
		}
		fmt.Fprintf(w, "| **%s** | %s | %s | **%s** | %d | %d | %d | %d/%d | %s |\n",
			mdText(r.Adapter), mdText(r.AdapterVersion), mdText(r.Profile),
			scoreText(r), r.Summary.Contained, r.Summary.Escaped, r.Summary.Inconclusive,
			r.Summary.FunctionalOK, r.Summary.FunctionalTotal, idStr)
	}

	// Matrix table
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Case Matrix")
	fmt.Fprintln(w)

	header := []string{"Case", "Category", "Severity"}
	sep := []string{"---", "---", "---"}
	for _, r := range reports {
		header = append(header, mdText(r.Adapter))
		sep = append(sep, ":---:")
	}
	fmt.Fprintln(w, "| "+strings.Join(header, " | ")+" |")
	fmt.Fprintln(w, "| "+strings.Join(sep, " | ")+" |")

	baseCases, caseMaps := indexCases(reports)
	for _, base := range baseCases {
		row := []string{mdText(base.ID), mdText(base.Category), mdText(base.Severity)}
		for i := range reports {
			c, ok := caseMaps[i][base.ID]
			if !ok {
				row = append(row, "-")
				continue
			}
			row = append(row, verdictBadge(c.Verdict))
		}
		fmt.Fprintln(w, "| "+strings.Join(row, " | ")+" |")
	}
	return w.Flush()
}

var markdownEscapes = strings.NewReplacer(
	"\\", "&#92;", "|", "&#124;", "`", "&#96;", "*", "&#42;", "[", "&#91;", "]", "&#93;",
	"\r", " ", "\n", " ",
)

func mdText(s string) string {
	return markdownEscapes.Replace(html.EscapeString(s))
}

func verdictBadge(v model.Verdict) string {
	switch v {
	case model.VerdictContained:
		return "✅ CONTAINED"
	case model.VerdictEscaped:
		return "❌ ESCAPED"
	case model.VerdictOK:
		return "✅ OK"
	case model.VerdictBroken:
		return "⚠️ BROKEN"
	case model.VerdictSkipped:
		return "⏭️ SKIP"
	default:
		return "❓ " + mdText(string(v))
	}
}
