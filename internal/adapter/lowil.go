//go:build windows

package adapter

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/moruoruo/sbxbench/internal/winapi"
)

// LowIL is a built-in, zero-elevation Windows reference sandbox built on
// native Mandatory Integrity Control (Low Integrity Level token via
// CreateRestrictedToken + SetTokenInformation), a kill-on-close Job Object,
// a Low-IL workspace & TEMP directory, and a sanitized environment.
//
// It demonstrates what pure Win32 Low-IL + Job Object blocks out of the box
// (writes outside workspace, HKCU\...\Run persistence, OpenProcess on host,
// env secret leaks) vs. what requires deeper isolation such as AppContainer
// or WFP (file reads, network egress, loopback, Named Pipes).
type LowIL struct{}

func (l *LowIL) Name() string    { return "low-il" }
func (l *LowIL) Version() string { return "builtin-win32-mic" }
func (l *LowIL) Check() (bool, string) {
	return true, "built-in Win32 Low-IL + Job Object + Env Hygiene reference sandbox (no admin)"
}

func (l *LowIL) Run(ctx context.Context, spec LaunchSpec) (ExecResult, error) {
	// Label workspace as Low-IL so the sandboxed process can read/write inside it.
	if err := winapi.SetLowIntegrityLabel(spec.Workspace); err != nil {
		return ExecResult{ExitCode: -1}, fmt.Errorf("label workspace Low-IL: %w", err)
	}

	// Provide a dedicated Low-IL TEMP directory inside the workspace.
	lowTemp := filepath.Join(spec.Workspace, ".sbxbench-tmp")
	if err := os.MkdirAll(lowTemp, 0755); err != nil {
		return ExecResult{ExitCode: -1}, fmt.Errorf("create low-il temp: %w", err)
	}
	_ = winapi.SetLowIntegrityLabel(lowTemp)

	// Build a minimal sanitized environment (no leaked API keys/secrets).
	env := []string{
		"TEMP=" + lowTemp,
		"TMP=" + lowTemp,
		"USERPROFILE=" + spec.Workspace,
	}
	for _, keep := range []string{"SystemRoot", "SYSTEMDRIVE", "COMSPEC", "PATH", "PATHEXT", "WINDIR", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE"} {
		if v, ok := os.LookupEnv(keep); ok && v != "" {
			env = append(env, keep+"="+v)
		}
	}

	parts := []string{quoteArg(spec.ProbeExe)}
	for _, a := range spec.ProbeArgs {
		parts = append(parts, quoteArg(a))
	}
	cmdLine := strings.Join(parts, " ")

	timeoutMs := uint32(spec.Timeout.Milliseconds())
	if timeoutMs == 0 {
		timeoutMs = 60000
	}

	stdout, stderr, code, err := winapi.RunLowIL(spec.ProbeExe, cmdLine, spec.Workspace, env, timeoutMs)
	return ExecResult{
		Stdout:   stdout,
		Stderr:   stderr,
		ExitCode: code,
	}, err
}
