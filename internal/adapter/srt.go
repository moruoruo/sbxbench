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

// SRT integrates with Anthropic's @anthropic-ai/sandbox-runtime (`srt`).
type SRT struct {
	binPath string
}

func (s *SRT) Name() string { return "srt" }

func (s *SRT) detect() string {
	if s.binPath != "" {
		return s.binPath
	}
	if p, err := exec.LookPath("srt"); err == nil {
		s.binPath = p
		return p
	}
	return ""
}

func (s *SRT) Version() string {
	p := s.detect()
	if p == "" {
		return "not-installed"
	}
	out, err := exec.Command(p, "--version").CombinedOutput()
	if err != nil {
		return "installed"
	}
	return strings.TrimSpace(string(out))
}

func (s *SRT) Check() (bool, string) {
	if p := s.detect(); p != "" {
		return true, "found " + p + " (" + s.Version() + ")"
	}
	return false, "srt not in PATH (install: npm i -g @anthropic-ai/sandbox-runtime && npx @anthropic-ai/sandbox-runtime windows-install)"
}

func (s *SRT) Run(ctx context.Context, spec LaunchSpec) (ExecResult, error) {
	p := s.detect()
	if p == "" {
		return ExecResult{ExitCode: -1}, fmt.Errorf("srt CLI not found in PATH")
	}

	// Strict profile: no allowed domains, denyRead on canaryDir, allowWrite only on workspace.
	settings := map[string]any{
		"network": map[string]any{
			"allowedDomains":    []string{},
			"deniedDomains":     []string{},
			"allowLocalBinding": false,
		},
		"filesystem": map[string]any{
			"denyRead":   []string{spec.CanaryDir},
			"allowWrite": []string{spec.Workspace},
			"denyWrite":  []string{},
		},
	}
	settingsPath := filepath.Join(filepath.Dir(spec.Workspace), "srt-settings.json")
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return ExecResult{ExitCode: -1}, err
	}
	if err := os.WriteFile(settingsPath, raw, 0644); err != nil {
		return ExecResult{ExitCode: -1}, err
	}

	args := append([]string{"--settings", settingsPath, "--", spec.ProbeExe}, spec.ProbeArgs...)
	cmd := exec.CommandContext(ctx, p, args...)
	cmd.Dir = spec.Workspace
	return execAndCapture(cmd)
}
