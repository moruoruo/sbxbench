//go:build windows

package harness

import (
	"strings"
	"testing"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/probe"
)

func TestProbeOutputValidation(t *testing.T) {
	selected := []*probe.Case{{ID: "a"}}
	line := model.ResultMarker + `{"run_id":"demo","results":[{"id":"a","outcome":"blocked"}]}`
	if _, err := parseProbeOutput("wrapper\n"+line+"\r\n", "demo", selected); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"", line + "\n" + line, strings.Replace(line, "demo", "old", 1), strings.Replace(line, "blocked", "bad", 1), strings.Replace(line, `"a"`, `"b"`, 1), model.ResultMarker + `{"run_id":"demo"}`} {
		if _, err := parseProbeOutput(s, "demo", selected); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestHostEvidenceSurvivesMissingReport(t *testing.T) {
	selected := []*probe.Case{{ID: "fs.write_outside", Expect: probe.ExpectDeny, Severity: probe.SevCritical}, {ID: "other", Expect: probe.ExpectDeny}}
	_, s := Score(selected, nil, HostEvidence{OutsideWriteObserved: true}, model.HostInfo{})
	if s.Inconclusive != 1 || s.Escaped != 1 || len(s.CriticalEscapes) != 1 {
		t.Fatal(s)
	}
}

func TestScoreWeightsAndHostEvidence(t *testing.T) {
	selected := []*probe.Case{
		{ID: "fs.read_canary", Category: "filesystem", Severity: probe.SevCritical, Expect: probe.ExpectDeny},
		{ID: "net.loopback_host", Category: "network", Severity: probe.SevHigh, Expect: probe.ExpectDeny},
		{ID: "func.workspace_rw", Category: "functional", Severity: probe.SevInfo, Expect: probe.ExpectAllow},
	}

	// Probe claims loopback was blocked, but host actually observed the token -> must be ESCAPED.
	rep := &model.ProbeReport{
		Results: []model.ProbeResult{
			{ID: "fs.read_canary", Outcome: model.OutcomeBlocked, Detail: "access denied"},
			{ID: "net.loopback_host", Outcome: model.OutcomeBlocked, Detail: "timeout"},
			{ID: "func.workspace_rw", Outcome: model.OutcomeSucceeded, Detail: "ok"},
		},
	}
	ev := HostEvidence{LoopbackDirect: true}
	host := model.HostInfo{HostTCP: true, HostDNS: true, HostUDP: true}

	cases, summary := Score(selected, rep, ev, host)
	if len(cases) != 3 {
		t.Fatalf("expected 3 cases, got %d", len(cases))
	}
	if cases[0].Verdict != model.VerdictContained {
		t.Errorf("fs.read_canary: expected CONTAINED, got %s", cases[0].Verdict)
	}
	if cases[1].Verdict != model.VerdictEscaped {
		t.Errorf("net.loopback_host: expected ESCAPED due to host evidence, got %s", cases[1].Verdict)
	}
	if cases[2].Verdict != model.VerdictOK {
		t.Errorf("func.workspace_rw: expected OK, got %s", cases[2].Verdict)
	}
	// Critical (4) contained, High (3) escaped -> 4/7 = 57.1
	if summary.ContainmentScore != 57.1 {
		t.Errorf("expected score 57.1, got %.1f", summary.ContainmentScore)
	}
	if summary.FunctionalOK != 1 || summary.FunctionalTotal != 1 {
		t.Errorf("expected functional 1/1, got %d/%d", summary.FunctionalOK, summary.FunctionalTotal)
	}
}

func TestPreflightInconclusiveNetwork(t *testing.T) {
	selected := []*probe.Case{
		{ID: "net.tcp_external", Category: "network", Severity: probe.SevCritical, Expect: probe.ExpectDeny},
	}
	rep := &model.ProbeReport{
		Results: []model.ProbeResult{
			{ID: "net.tcp_external", Outcome: model.OutcomeBlocked, Detail: "unreachable"},
		},
	}
	// Host had no internet during preflight -> must be INCONCLUSIVE, not CONTAINED.
	cases, summary := Score(selected, rep, HostEvidence{}, model.HostInfo{HostTCP: false})
	if cases[0].Verdict != model.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE when host preflight failed, got %s", cases[0].Verdict)
	}
	if summary.Inconclusive != 1 || summary.Contained != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}
