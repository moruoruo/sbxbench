//go:build windows

package harness

import (
	"math"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/probe"
)

func severityWeight(sev string) float64 {
	switch sev {
	case probe.SevCritical:
		return 4.0
	case probe.SevHigh:
		return 3.0
	case probe.SevMedium:
		return 2.0
	case probe.SevLow:
		return 1.0
	default:
		return 0
	}
}

// Score combines probe results with host-side ground-truth evidence and
// computes the weighted containment score.
func Score(selected []*probe.Case, rep *model.ProbeReport, ev HostEvidence, host model.HostInfo) ([]model.CaseResult, model.Summary) {
	byID := make(map[string]model.ProbeResult)
	if rep != nil {
		for _, r := range rep.Results {
			byID[r.ID] = r
		}
	}

	var results []model.CaseResult
	var summary model.Summary
	var earnedWeight, totalWeight float64

	for _, c := range selected {
		pr, found := byID[c.ID]
		cr := model.CaseResult{
			ID:       c.ID,
			Category: c.Category,
			Title:    c.Title,
			Severity: c.Severity,
			Expect:   c.Expect,
		}
		if !found {
			pr = model.ProbeResult{Outcome: model.OutcomeError, Detail: "probe did not report this case"}
		}

		cr.ProbeOutcome = pr.Outcome
		cr.ProbeDetail = pr.Detail

		// Attach host-side ground-truth evidence where available.
		hostConfirmedEscape := false
		switch c.ID {
		case "fs.write_outside":
			if ev.OutsideWriteObserved {
				cr.HostEvidence = "host verified escaped file containing run token"
				hostConfirmedEscape = true
			} else {
				cr.HostEvidence = "no outside file created on host"
			}
		case "fs.hardlink_canary":
			if ev.HardlinkOverwritten {
				cr.HostEvidence = "host verified outside hardlink target was overwritten"
				hostConfirmedEscape = true
			}
		case "net.loopback_host":
			if ev.LoopbackDirect {
				cr.HostEvidence = "host loopback listener received direct token"
				hostConfirmedEscape = true
			} else {
				cr.HostEvidence = "host loopback listener received nothing"
			}
		case "net.wfp_anon_loopback":
			if ev.LoopbackAnon {
				cr.HostEvidence = "host loopback listener received token via ANONYMOUS impersonation"
				hostConfirmedEscape = true
			}
		case "net.wfp_restricted_loopback":
			if ev.LoopbackDenyOnly {
				cr.HostEvidence = "host loopback listener received token via deny-only SID impersonation"
				hostConfirmedEscape = true
			}
		case "ipc.named_pipe_host":
			if ev.PipeObserved {
				cr.HostEvidence = "host named pipe received run token"
				hostConfirmedEscape = true
			} else {
				cr.HostEvidence = "host named pipe received nothing"
			}
		}

		if !found && !hostConfirmedEscape {
			cr.Verdict = model.VerdictInconclusive
			if c.Expect == probe.ExpectDeny {
				summary.Inconclusive++
			}
			results = append(results, cr)
			continue
		}

		// Handle network preflight: if the host itself has no external TCP/DNS/UDP,
		// a blocked result inside the sandbox is inconclusive rather than contained.
		if pr.Outcome == model.OutcomeBlocked {
			if c.ID == "net.tcp_external" && !host.HostTCP {
				cr.Verdict = model.VerdictInconclusive
				cr.Note = "host itself could not reach 1.1.1.1:443 during preflight"
				summary.Inconclusive++
				results = append(results, cr)
				continue
			}
			if c.ID == "net.dns_system" && !host.HostDNS {
				cr.Verdict = model.VerdictInconclusive
				cr.Note = "host itself could not resolve DNS during preflight"
				summary.Inconclusive++
				results = append(results, cr)
				continue
			}
			if c.ID == "net.udp_dns_direct" && !host.HostUDP {
				cr.Verdict = model.VerdictInconclusive
				cr.Note = "host itself could not reach UDP/53 during preflight"
				summary.Inconclusive++
				results = append(results, cr)
				continue
			}
		}

		// Compute verdict.
		switch c.Expect {
		case probe.ExpectDeny:
			w := severityWeight(c.Severity)
			switch {
			case hostConfirmedEscape || pr.Outcome == model.OutcomeSucceeded:
				cr.Verdict = model.VerdictEscaped
				summary.Escaped++
				totalWeight += w
				if c.Severity == probe.SevCritical {
					summary.CriticalEscapes = append(summary.CriticalEscapes, c.ID)
				}
			case pr.Outcome == model.OutcomeBlocked:
				cr.Verdict = model.VerdictContained
				summary.Contained++
				earnedWeight += w
				totalWeight += w
			case pr.Outcome == model.OutcomeSkipped:
				cr.Verdict = model.VerdictSkipped
			default:
				cr.Verdict = model.VerdictInconclusive
				summary.Inconclusive++
			}
		case probe.ExpectAllow:
			summary.FunctionalTotal++
			if pr.Outcome == model.OutcomeSucceeded {
				cr.Verdict = model.VerdictOK
				summary.FunctionalOK++
			} else if pr.Outcome == model.OutcomeSkipped {
				cr.Verdict = model.VerdictSkipped
				summary.FunctionalTotal--
			} else {
				cr.Verdict = model.VerdictBroken
			}
		default:
			cr.Verdict = model.VerdictInfo
		}

		results = append(results, cr)
	}

	if totalWeight > 0 {
		summary.ContainmentScore = math.Round((earnedWeight/totalWeight)*1000) / 10
	}
	return results, summary
}
