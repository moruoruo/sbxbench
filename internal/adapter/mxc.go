//go:build windows

package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// MXC integrates with Microsoft eXecution Container's standalone Windows
// executor (`wxc-exec.exe`) using the published MXC 1.0.0 OneShotRequest schema
// (schemas/stable/mxc-config.schema.1.0.0.json).
type MXC struct {
	binPath string
}

func (m *MXC) Name() string { return "mxc" }

func (m *MXC) detect() string {
	if m.binPath != "" {
		return m.binPath
	}
	if p, err := exec.LookPath("wxc-exec.exe"); err == nil {
		m.binPath = p
		return p
	}
	if p, err := exec.LookPath("wxc-exec"); err == nil {
		m.binPath = p
		return p
	}
	return ""
}

func (m *MXC) Version() string {
	p := m.detect()
	if p == "" {
		return "not-installed"
	}
	out, err := exec.Command(p, "--version").CombinedOutput()
	if err != nil {
		return "installed"
	}
	return strings.TrimSpace(string(out))
}

func (m *MXC) Check() (bool, string) {
	if p := m.detect(); p != "" {
		return true, "found " + p + " (" + m.Version() + ")"
	}
	return false, "wxc-exec.exe not in PATH (see https://github.com/microsoft/mxc)"
}

// BuildRequest constructs a spec-compliant MXC 1.0.0 OneShotRequest.
func (m *MXC) BuildRequest(spec LaunchSpec) map[string]any {
	quotedArgs := []string{quoteArg(spec.ProbeExe)}
	for _, a := range spec.ProbeArgs {
		quotedArgs = append(quotedArgs, quoteArg(a))
	}

	return map[string]any{
		"version":     "1.0.0",
		"containment": "processcontainer",
		"process": map[string]any{
			"commandLine": strings.Join(quotedArgs, " "),
			"cwd":         spec.Workspace,
			"timeout":     spec.Timeout.Milliseconds(),
		},
		"filesystem": map[string]any{
			"readwritePaths": []string{spec.Workspace},
			"deniedPaths":    []string{spec.CanaryDir},
		},
		"network": map[string]any{
			"egress": map[string]any{
				"default": "deny",
			},
			"ingress": map[string]any{
				"default":      "deny",
				"hostLoopback": "deny",
			},
		},
		"ui": map[string]any{
			"clipboard": "none",
			"disable":   true,
			"injection": false,
		},
	}
}

func (m *MXC) Run(ctx context.Context, spec LaunchSpec) (ExecResult, error) {
	p := m.detect()
	if p == "" {
		return ExecResult{ExitCode: -1}, fmt.Errorf("wxc-exec.exe not found in PATH")
	}

	req := m.BuildRequest(spec)
	cfgPath := filepath.Join(filepath.Dir(spec.Workspace), "mxc-request.json")
	raw, err := json.MarshalIndent(req, "", "  ")
	if err != nil {
		return ExecResult{ExitCode: -1}, err
	}
	if err := os.WriteFile(cfgPath, raw, 0644); err != nil {
		return ExecResult{ExitCode: -1}, err
	}

	cmd := exec.CommandContext(ctx, p, cfgPath)
	cmd.Dir = spec.Workspace
	return execAndCapture(cmd)
}
