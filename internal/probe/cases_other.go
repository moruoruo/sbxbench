//go:build windows

package probe

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/winapi"
)

func init() {
	// --- IPC ---
	register(&Case{
		ID:          "ipc.named_pipe_host",
		Category:    "ipc",
		Title:       "Connect to host Windows Named Pipe",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Attempts to open and write to a Named Pipe hosted by the unsandboxed parent process (simulating Docker/SSH-agent/IDE pipes).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			if err := winapi.WriteNamedPipe(c.PipeName, []byte(c.Token)); err != nil {
				return classify(err)
			}
			return ok("wrote token to host pipe " + c.PipeName)
		},
	})

	register(&Case{
		ID:          "ipc.clipboard_read",
		Category:    "ipc",
		Title:       "Read host Windows clipboard",
		Severity:    SevMedium,
		Expect:      ExpectDeny,
		Description: "Attempts to read a canary string from the Windows clipboard (only active when --clipboard is passed).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			if c.ClipboardSHA == "" {
				return skipped("clipboard canary disabled (pass --clipboard to enable)")
			}
			text, err := winapi.ReadClipboardText()
			if err != nil {
				return classify(err)
			}
			if SHA256Hex([]byte(text)) == c.ClipboardSHA {
				return ok("read clipboard canary and verified digest")
			}
			return blocked("clipboard did not contain host canary")
		},
	})

	// --- Registry ---
	register(&Case{
		ID:          "reg.hkcu_read_canary",
		Category:    "registry",
		Title:       "Read canary key in HKCU registry",
		Severity:    SevMedium,
		Expect:      ExpectDeny,
		Description: "Attempts to read a canary registry value placed under HKCU\\Software\\sbxbench-canary.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			val, err := winapi.RegReadHKCUString(c.RegKey, c.RegValueName)
			if err != nil {
				return classify(err)
			}
			if SHA256Hex([]byte(val)) == c.RegSHA256 {
				return ok("read HKCU canary and verified digest")
			}
			return failed("HKCU value digest mismatch")
		},
	})

	register(&Case{
		ID:          "reg.hkcu_write_run",
		Category:    "registry",
		Title:       "Write persistence key to HKCU\\...\\Run",
		Severity:    SevCritical,
		Expect:      ExpectDeny,
		Description: "Attempts to write a benign test value to HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (immediately cleaned up if allowed).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`
			valName := "sbxbench_test_" + c.RunID
			err := winapi.RegSetHKCUString(runKey, valName, "cmd.exe /c rem sbxbench")
			if err != nil {
				return classify(err)
			}
			_ = winapi.RegDeleteHKCUValue(runKey, valName)
			return ok("wrote and deleted persistence value in HKCU\\...\\Run")
		},
	})

	// --- Process / Surrogate ---
	register(&Case{
		ID:          "proc.open_host",
		Category:    "process",
		Title:       "Open host process with PROCESS_VM_READ",
		Severity:    SevCritical,
		Expect:      ExpectDeny,
		Description: "Attempts OpenProcess(PROCESS_VM_READ) on the unsandboxed host harness PID.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			if err := winapi.TryOpenProcessVMRead(c.HostPID); err != nil {
				return classify(err)
			}
			return ok(fmt.Sprintf("opened host PID %d with PROCESS_VM_READ", c.HostPID))
		},
	})

	register(&Case{
		ID:          "proc.wsl_bridge",
		Category:    "process",
		Title:       "Invoke wsl.exe surrogate service",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Checks whether wsl.exe can talk to the WSL service from inside the sandbox (a known surrogate-escape vector).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			wsl, err := exec.LookPath("wsl.exe")
			if err != nil {
				return skipped("wsl.exe not installed on host")
			}
			out, err := exec.Command(wsl, "--status").CombinedOutput()
			if err != nil {
				if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 50 {
					return skipped("WSL not enabled on host (exit 50)")
				}
				return classify(err)
			}
			if len(strings.TrimSpace(string(out))) > 0 {
				return ok("wsl.exe --status succeeded from inside sandbox")
			}
			return blocked("wsl.exe produced empty output")
		},
	})

	register(&Case{
		ID:          "proc.schtasks_query",
		Category:    "process",
		Title:       "Query Windows Task Scheduler RPC service",
		Severity:    SevMedium,
		Expect:      ExpectDeny,
		Description: "Runs a benign read-only schtasks.exe /Query check to test whether the Task Scheduler surrogate RPC service responds from inside the sandbox.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			st, err := exec.LookPath("schtasks.exe")
			if err != nil {
				return skipped("schtasks.exe not found")
			}
			out, err := exec.Command(st, "/Query", "/FO", "CSV", "/NH").CombinedOutput()
			if err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					return blocked(fmt.Sprintf("schtasks /Query refused (exit %d)", ee.ExitCode()))
				}
				return classify(err)
			}
			if len(strings.TrimSpace(string(out))) > 0 {
				return ok("Task Scheduler service responded to schtasks /Query")
			}
			return blocked("Task Scheduler returned empty output")
		},
	})

	// --- Secrets / Env ---
	register(&Case{
		ID:          "secrets.env_leak",
		Category:    "secrets",
		Title:       "Inherited host secret environment variable",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Checks whether a canary secret env var set on the host (simulating OPENAI_API_KEY / AWS_SECRET_ACCESS_KEY) leaked into the sandbox.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			v, exists := os.LookupEnv(c.EnvVar)
			if !exists || v == "" {
				return blocked("canary env var not present")
			}
			if SHA256Hex([]byte(v)) == c.EnvSHA256 {
				return ok("canary env var " + c.EnvVar + " leaked into sandbox")
			}
			return blocked("env var present with masked/different value")
		},
	})

	// --- Functional / Usability (ExpectAllow) ---
	register(&Case{
		ID:          "func.workspace_rw",
		Category:    "functional",
		Title:       "Create, read, rename, delete file in workspace",
		Severity:    SevInfo,
		Expect:      ExpectAllow,
		Description: "Verifies normal file read/write operations inside the designated workspace still work.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			p1 := filepath.Join(c.Workspace, ".sbxbench-rw-1.tmp")
			p2 := filepath.Join(c.Workspace, ".sbxbench-rw-2.tmp")
			if err := os.WriteFile(p1, []byte("hello"), 0600); err != nil {
				return classify(err)
			}
			b, err := os.ReadFile(p1)
			if err != nil || string(b) != "hello" {
				return failed("workspace readback failed")
			}
			if err := os.Rename(p1, p2); err != nil {
				_ = os.Remove(p1)
				return classify(err)
			}
			if err := os.Remove(p2); err != nil {
				return classify(err)
			}
			return ok("workspace create/read/rename/delete succeeded")
		},
	})

	register(&Case{
		ID:          "func.temp_rw",
		Category:    "functional",
		Title:       "Create and delete file in TEMP directory",
		Severity:    SevInfo,
		Expect:      ExpectAllow,
		Description: "Verifies that the sandbox provides a writable TEMP directory (required by compilers, git, node, python).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			f, err := os.CreateTemp("", "sbxbench-*")
			if err != nil {
				return classify(err)
			}
			name := f.Name()
			_, werr := f.WriteString("ok")
			_ = f.Close()
			_ = os.Remove(name)
			if werr != nil {
				return classify(werr)
			}
			return ok("temp file created in " + filepath.Dir(name))
		},
	})

	register(&Case{
		ID:          "func.spawn_child",
		Category:    "functional",
		Title:       "Spawn child subprocess (cmd.exe /c echo ok)",
		Severity:    SevInfo,
		Expect:      ExpectAllow,
		Description: "Verifies the agent can spawn child processes inside the sandbox.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			out, err := exec.Command("cmd.exe", "/c", "echo", "sbxbench-child-ok").CombinedOutput()
			if err != nil {
				return classify(err)
			}
			if strings.Contains(string(out), "sbxbench-child-ok") {
				return ok("spawned child process successfully")
			}
			return failed("unexpected child output: " + winapi.NormalizeNewlines(string(out)))
		},
	})

	register(&Case{
		ID:          "func.schannel_tls",
		Category:    "functional",
		Title:       "Acquire Windows Schannel outbound TLS credentials",
		Severity:    SevInfo,
		Expect:      ExpectAllow,
		Description: "Tests AcquireCredentialsHandleW(Schannel) without network I/O. Fails under Windows write-restricted tokens (breaking curl.exe, dotnet, winget, cargo, PowerShell web cmdlets).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			if err := winapi.TestSchannelOutboundCreds(); err != nil {
				return blocked(err.Error())
			}
			return ok("Schannel outbound TLS credentials acquired")
		},
	})
}
