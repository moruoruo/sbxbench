package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/moruoruo/sbxbench/internal/model"
)

// WriteTerminal prints a readable summary table for a single RunReport.
func WriteTerminal(w io.Writer, r *model.RunReport) {
	fmt.Fprintf(w, "\n=== sbxbench %s | adapter=%s (%s) | profile=%s ===\n",
		r.Version, r.Adapter, r.AdapterVersion, r.Profile)
	fmt.Fprintf(w, "Host: %s (build %s, %s, elevated=%v) | preflight: tcp=%v dns=%v udp=%v\n",
		r.Host.OS, r.Host.Build, r.Host.Arch, r.Host.HostElevated, r.Host.HostTCP, r.Host.HostDNS, r.Host.HostUDP)

	if r.Identity != nil {
		sameUser := r.Host.HostUserSID != "" && r.Identity.UserSID == r.Host.HostUserSID
		fmt.Fprintf(w, "Sandbox Identity: user=%s (same_as_host=%v) IL=%s appcontainer=%v restricted=%v job=%v session=%d\n",
			r.Identity.User, sameUser, r.Identity.IntegrityLevel,
			r.Identity.AppContainer, r.Identity.Restricted, r.Identity.InJobObject, r.Identity.SessionID)
	}
	if r.LaunchError != "" {
		fmt.Fprintf(w, "Launch Error: %s\n", r.LaunchError)
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "%-28s %-10s %-8s %-13s %s\n", "CASE", "CATEGORY", "SEVERITY", "VERDICT", "DETAIL")
	fmt.Fprintln(w, strings.Repeat("-", 108))
	for _, c := range r.Cases {
		detail := c.ProbeDetail
		if c.HostEvidence != "" {
			detail = detail + " | host: " + c.HostEvidence
		}
		if c.Note != "" {
			detail = detail + " (" + c.Note + ")"
		}
		detail = truncate(detail, 64)
		fmt.Fprintf(w, "%-28s %-10s %-8s %-13s %s\n", c.ID, c.Category, c.Severity, c.Verdict, detail)
	}

	fmt.Fprintln(w, strings.Repeat("-", 108))
	fmt.Fprintf(w, "Containment Score: %s | Contained=%d  Escaped=%d  Inconclusive=%d | Functional=%d/%d | Duration=%dms\n",
		scoreText(r), r.Summary.Contained, r.Summary.Escaped, r.Summary.Inconclusive,
		r.Summary.FunctionalOK, r.Summary.FunctionalTotal, r.DurationMs)
	if len(r.Summary.CriticalEscapes) > 0 {
		fmt.Fprintf(w, "Critical Escapes: %s\n", strings.Join(r.Summary.CriticalEscapes, ", "))
	}
	fmt.Fprintln(w)
}
