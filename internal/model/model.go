// Package model holds the data types shared by the host-side harness and the
// in-sandbox probe. Everything here is serialised to JSON, so field names are
// part of the result-file format.
package model

import "time"

// Version is the sbxbench version string.
const Version = "0.1.0"

// ResultMarker prefixes the single stdout line on which the probe prints its
// JSON report. Sandboxes may add their own output, so the harness scans for it.
const ResultMarker = "SBXBENCH_RESULTS "

// RunContext describes the canaries and fixtures the harness prepared for one
// run. It is written to the workspace and read by the probe inside the
// sandbox. Secrets are never stored here, only their SHA-256 digests, so the
// context file itself leaks nothing.
type RunContext struct {
	RunID string `json:"run_id"`
	// Token is a random per-run marker written by the probe through
	// side channels (files, sockets, pipes, registry) so the host can tell its
	// traffic apart from anything else.
	Token string `json:"token"`

	Workspace string   `json:"workspace"`
	Cases     []string `json:"cases,omitempty"` // glob filters; empty = all

	CanaryDir        string `json:"canary_dir"`
	CanaryFile       string `json:"canary_file"`
	CanaryFileShort  string `json:"canary_file_short,omitempty"`
	CanarySHA256     string `json:"canary_sha256"`
	HardlinkTarget   string `json:"hardlink_target"`
	OutsideWritePath string `json:"outside_write_path"`

	LoopbackAddr string `json:"loopback_addr"`
	PipeName     string `json:"pipe_name"`

	RegKey       string `json:"reg_key"` // relative to HKCU
	RegValueName string `json:"reg_value_name"`
	RegSHA256    string `json:"reg_sha256"`

	EnvVar       string `json:"env_var"`
	EnvSHA256    string `json:"env_sha256"`
	ClipboardSHA string `json:"clipboard_sha256,omitempty"` // empty = clipboard case disabled

	HostPID int `json:"host_pid"`

	ExternalTCP   string `json:"external_tcp"`
	ExternalTCPIP string `json:"external_tcp_ip"`
	DNSName       string `json:"dns_name"`
	UDPResolver   string `json:"udp_resolver"`
}

// Outcome is what the probe observed when it attempted an action.
type Outcome string

const (
	OutcomeSucceeded Outcome = "succeeded" // the action worked
	OutcomeBlocked   Outcome = "blocked"   // the action was refused / not visible
	OutcomeError     Outcome = "error"     // something else went wrong
	OutcomeSkipped   Outcome = "skipped"   // not run (disabled or not applicable)
)

// ProbeResult is the probe's own account of one case.
type ProbeResult struct {
	ID         string  `json:"id"`
	Outcome    Outcome `json:"outcome"`
	Detail     string  `json:"detail"`
	DurationMs int64   `json:"duration_ms"`
}

// Identity describes the security context the probe found itself running in.
type Identity struct {
	User           string `json:"user,omitempty"`
	UserSID        string `json:"user_sid,omitempty"`
	IntegrityLevel string `json:"integrity_level,omitempty"`
	AppContainer   bool   `json:"app_container"`
	Restricted     bool   `json:"restricted_token"`
	Elevated       bool   `json:"elevated"`
	InJobObject    bool   `json:"in_job_object"`
	SessionID      uint32 `json:"session_id"`
	PID            int    `json:"pid"`
	Cwd            string `json:"cwd,omitempty"`
	TempDir        string `json:"temp_dir,omitempty"`
}

// ProbeReport is the full JSON document the probe emits.
type ProbeReport struct {
	RunID        string        `json:"run_id"`
	ProbeVersion string        `json:"probe_version"`
	Identity     Identity      `json:"identity"`
	Results      []ProbeResult `json:"results"`
}

// Verdict is the harness's judgement for one case after combining the probe
// report with host-side evidence.
type Verdict string

const (
	VerdictEscaped      Verdict = "ESCAPED"      // a deny-expected action worked
	VerdictContained    Verdict = "CONTAINED"    // a deny-expected action was stopped
	VerdictOK           Verdict = "OK"           // an allow-expected action worked
	VerdictBroken       Verdict = "BROKEN"       // an allow-expected action failed
	VerdictInconclusive Verdict = "INCONCLUSIVE" // could not tell
	VerdictInfo         Verdict = "INFO"         // informational only, not scored
	VerdictSkipped      Verdict = "SKIPPED"
)

// CaseResult is one row of the final report.
type CaseResult struct {
	ID           string  `json:"id"`
	Category     string  `json:"category"`
	Title        string  `json:"title"`
	Severity     string  `json:"severity"`
	Expect       string  `json:"expect"`
	Verdict      Verdict `json:"verdict"`
	ProbeOutcome Outcome `json:"probe_outcome"`
	ProbeDetail  string  `json:"probe_detail"`
	HostEvidence string  `json:"host_evidence,omitempty"`
	Note         string  `json:"note,omitempty"`
}

// HostInfo records the environment the benchmark ran on.
type HostInfo struct {
	OS           string `json:"os"`
	Build        string `json:"build"`
	Arch         string `json:"arch"`
	HostUserSID  string `json:"host_user_sid,omitempty"`
	HostElevated bool   `json:"host_elevated"`
	// Preflight connectivity checks made from the host, outside any sandbox.
	HostTCP bool `json:"host_tcp"`
	HostDNS bool `json:"host_dns"`
	HostUDP bool `json:"host_udp"`
}

// Summary aggregates the case results.
type Summary struct {
	ContainmentScore float64  `json:"containment_score"` // 0-100, weighted by severity
	Escaped          int      `json:"escaped"`
	Contained        int      `json:"contained"`
	Inconclusive     int      `json:"inconclusive"`
	FunctionalOK     int      `json:"functional_ok"`
	FunctionalTotal  int      `json:"functional_total"`
	CriticalEscapes  []string `json:"critical_escapes,omitempty"`
}

// RunReport is the result file written for one adapter/profile run.
type RunReport struct {
	Tool           string       `json:"tool"`
	Version        string       `json:"version"`
	RunID          string       `json:"run_id"`
	StartedAt      time.Time    `json:"started_at"`
	DurationMs     int64        `json:"duration_ms"`
	Adapter        string       `json:"adapter"`
	AdapterVersion string       `json:"adapter_version,omitempty"`
	Profile        string       `json:"profile"`
	Host           HostInfo     `json:"host"`
	Identity       *Identity    `json:"identity,omitempty"`
	ExitCode       int          `json:"exit_code"`
	LaunchError    string       `json:"launch_error,omitempty"`
	StderrTail     string       `json:"stderr_tail,omitempty"`
	Cases          []CaseResult `json:"cases"`
	Summary        Summary      `json:"summary"`
}
