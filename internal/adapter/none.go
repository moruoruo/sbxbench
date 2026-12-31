//go:build windows

package adapter

import (
	"bytes"
	"context"
	"os/exec"
)

// None runs the probe directly on the host with zero sandboxing.
// It serves as the 0% containment baseline and verifies that every canary works.
type None struct{}

func (n *None) Name() string    { return "none" }
func (n *None) Version() string { return "unsandboxed-baseline" }
func (n *None) Check() (bool, string) {
	return true, "always available (unsandboxed host baseline)"
}

func (n *None) Run(ctx context.Context, spec LaunchSpec) (ExecResult, error) {
	cmd := exec.CommandContext(ctx, spec.ProbeExe, spec.ProbeArgs...)
	cmd.Dir = spec.Workspace
	return execAndCapture(cmd)
}

func execAndCapture(cmd *exec.Cmd) (ExecResult, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := ExecResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		res.ExitCode = -1
		return res, err
	}
	return res, nil
}
