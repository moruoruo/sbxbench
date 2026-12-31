//go:build windows

// Package adapter defines sandbox backends that launch the sbxbench probe
// inside a target sandbox technology.
package adapter

import (
	"context"
	"time"
)

// LaunchSpec tells an adapter what to run and which paths are allowed/denied.
type LaunchSpec struct {
	Workspace string
	CanaryDir string
	ProbeExe  string
	ProbeArgs []string
	Profile   string // "strict" (default)
	Timeout   time.Duration
}

// ExecResult holds the raw process execution output from an adapter.
type ExecResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Adapter wraps a sandbox implementation (e.g. MXC, srt, custom wrapper, none).
type Adapter interface {
	Name() string
	Version() string
	// Check reports whether this adapter is available on the current machine.
	Check() (available bool, detail string)
	// Run launches spec.ProbeExe with spec.ProbeArgs inside the sandbox.
	Run(ctx context.Context, spec LaunchSpec) (ExecResult, error)
}
