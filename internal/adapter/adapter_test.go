//go:build windows

package adapter

import (
	"testing"
	"time"
)

func TestMXCBuildRequestSchema100(t *testing.T) {
	m := &MXC{}
	req := m.BuildRequest(LaunchSpec{
		Workspace: `C:\tmp\ws`,
		CanaryDir: `C:\tmp\canary`,
		ProbeExe:  `C:\tmp\ws\sbxbench-probe.exe`,
		ProbeArgs: []string{"__probe", "--ctx", `C:\tmp\ws\.sbxbench-ctx.json`},
		Timeout:   30 * time.Second,
	})

	if req["version"] != "1.0.0" {
		t.Fatalf("expected version 1.0.0, got %v", req["version"])
	}
	if req["containment"] != "processcontainer" {
		t.Fatalf("expected containment processcontainer, got %v", req["containment"])
	}
	fs, ok := req["filesystem"].(map[string]any)
	if !ok {
		t.Fatalf("missing filesystem block")
	}
	if _, ok := fs["readwritePaths"]; !ok {
		t.Fatalf("expected readwritePaths in MXC 1.0.0 filesystem block")
	}
	if _, ok := fs["deniedPaths"]; !ok {
		t.Fatalf("expected deniedPaths in MXC 1.0.0 filesystem block")
	}
}

func TestQuoteArg(t *testing.T) {
	if got := quoteArg(`C:\simple\path.exe`); got != `C:\simple\path.exe` {
		t.Errorf("unexpected quoting: %s", got)
	}
	if got := quoteArg(`C:\Program Files\app.exe`); got != `"C:\Program Files\app.exe"` {
		t.Errorf("expected quotes around path with space, got %s", got)
	}
}
