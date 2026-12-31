package report

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/moruoruo/sbxbench/internal/model"
)

func TestReportTextAndStatus(t *testing.T) {
	reps := sampleReports()
	reps[0].Adapter = "<b>name</b>|x\nend"
	reps[0].LaunchError = "failed"
	reps[1].Summary = model.Summary{}
	reps[1].Identity.UserSID = ""
	reps[1].Cases[0].ProbeDetail = strings.Repeat("测😀", 60)
	var md, html, terminal bytes.Buffer
	if err := WriteMarkdownComparison(&md, reps); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTMLComparison(&html, reps); err != nil {
		t.Fatal(err)
	}
	WriteTerminal(&terminal, reps[1])
	for _, s := range []string{md.String(), html.String()} {
		for _, want := range []string{"FAILED", "N/A", "unknown", "&lt;b&gt;"} {
			if !strings.Contains(s, want) {
				t.Errorf("missing %q", want)
			}
		}
	}
	if !strings.Contains(md.String(), "&#124;x end") {
		t.Error("unescaped Markdown cell")
	}
	if !utf8.Valid(terminal.Bytes()) || strings.Contains(html.String(), "�") {
		t.Error("broken UTF-8")
	}
	if strings.Contains(html.String(), "#ZgotmplZ") {
		t.Error("invalid HTML template output")
	}
}

func sampleReports() []*model.RunReport {
	base := &model.RunReport{
		Version:        "0.1.0-dev",
		Adapter:        "none",
		AdapterVersion: "unsandboxed-baseline",
		Profile:        "strict",
		Host:           model.HostInfo{OS: "Windows 11", Build: "26200", Arch: "amd64", HostUserSID: "S-1-5-21-1001"},
		Identity:       &model.Identity{UserSID: "S-1-5-21-1001", IntegrityLevel: "Medium"},
		Cases: []model.CaseResult{
			{ID: "fs.write_outside", Category: "filesystem", Title: "Write outside", Severity: "critical", Verdict: model.VerdictEscaped, ProbeDetail: "wrote file"},
			{ID: "func.workspace_rw", Category: "functional", Title: "Workspace RW", Severity: "info", Verdict: model.VerdictOK, ProbeDetail: "ok"},
		},
		Summary: model.Summary{ContainmentScore: 0.0, Escaped: 1, FunctionalOK: 1, FunctionalTotal: 1},
	}
	low := &model.RunReport{
		Version:        "0.1.0-dev",
		Adapter:        "low-il",
		AdapterVersion: "builtin-win32-mic",
		Profile:        "strict",
		Host:           model.HostInfo{OS: "Windows 11", Build: "26200", Arch: "amd64", HostUserSID: "S-1-5-21-1001"},
		Identity:       &model.Identity{UserSID: "S-1-5-21-1001", IntegrityLevel: "Low", Restricted: true, InJobObject: true},
		Cases: []model.CaseResult{
			{ID: "fs.write_outside", Category: "filesystem", Title: "Write outside", Severity: "critical", Verdict: model.VerdictContained, ProbeDetail: "access denied"},
			{ID: "func.workspace_rw", Category: "functional", Title: "Workspace RW", Severity: "info", Verdict: model.VerdictOK, ProbeDetail: "ok"},
		},
		Summary: model.Summary{ContainmentScore: 100.0, Contained: 1, FunctionalOK: 1, FunctionalTotal: 1},
	}
	return []*model.RunReport{base, low}
}

func TestMarkdownAndHTMLComparison(t *testing.T) {
	reps := sampleReports()

	var md bytes.Buffer
	WriteMarkdownComparison(&md, reps)
	s := md.String()
	for _, want := range []string{"| **none** |", "| **low-il** |", "❌ ESCAPED", "✅ CONTAINED", "Job=true"} {
		if !strings.Contains(s, want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	var html bytes.Buffer
	if err := WriteHTMLComparison(&html, reps); err != nil {
		t.Fatalf("WriteHTMLComparison failed: %v", err)
	}
	hs := html.String()
	for _, want := range []string{"<!DOCTYPE html>", "low-il", "CONTAINED", "Escapes / Broken only"} {
		if !strings.Contains(hs, want) {
			t.Errorf("html missing %q", want)
		}
	}
}
