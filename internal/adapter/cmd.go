//go:build windows

package adapter

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// CustomCmd wraps any external sandbox CLI via a template string.
// Placeholders:
//
//	{workspace}  - path to the allowed workspace directory
//	{canary_dir} - path to the denied outside canary directory
//	{probe}      - path to sbxbench-probe.exe
//	{cmd}        - full quoted probe command (probe + args)
//
// Example:
//
//	sbxbench run --adapter cmd --wrap "isobox --rw {workspace} -- {cmd}"
type CustomCmd struct {
	Label    string
	Template string
}

func (c *CustomCmd) Name() string {
	if c.Label != "" {
		return c.Label
	}
	return "cmd"
}

func (c *CustomCmd) Version() string { return "custom-wrapper" }

func (c *CustomCmd) Check() (bool, string) {
	if strings.TrimSpace(c.Template) == "" {
		return false, "requires --wrap template (e.g. \"mysandbox --rw {workspace} -- {cmd}\")"
	}
	return true, "template: " + c.Template
}

func (c *CustomCmd) Run(ctx context.Context, spec LaunchSpec) (ExecResult, error) {
	if strings.TrimSpace(c.Template) == "" {
		return ExecResult{ExitCode: -1}, fmt.Errorf("custom cmd adapter requires --wrap template")
	}
	quotedParts := []string{quoteArg(spec.ProbeExe)}
	for _, a := range spec.ProbeArgs {
		quotedParts = append(quotedParts, quoteArg(a))
	}
	fullCmd := strings.Join(quotedParts, " ")

	expanded := c.Template
	expanded = strings.ReplaceAll(expanded, "{workspace}", quoteArg(spec.Workspace))
	expanded = strings.ReplaceAll(expanded, "{canary_dir}", quoteArg(spec.CanaryDir))
	expanded = strings.ReplaceAll(expanded, "{probe}", quoteArg(spec.ProbeExe))
	expanded = strings.ReplaceAll(expanded, "{cmd}", fullCmd)

	cmd := exec.CommandContext(ctx, "cmd.exe", "/c", expanded)
	cmd.Dir = spec.Workspace
	return execAndCapture(cmd)
}

func quoteArg(s string) string {
	if strings.ContainsAny(s, " \t\"") {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return s
}
