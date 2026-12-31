//go:build windows

// Package harness sets up host-side canaries, invokes a sandbox adapter,
// cross-checks probe output against host-side evidence, and computes scores.
package harness

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/probe"
	"github.com/moruoruo/sbxbench/internal/winapi"
)

// Fixtures holds all temporary host-side resources created for one run.
type Fixtures struct {
	RunID     string
	BaseDir   string
	Workspace string
	CanaryDir string
	Context   model.RunContext
	CtxPath   string
	ProbeExe  string
	HostInfo  model.HostInfo
	EnvSecret string

	savedClipboard    string
	clipboardModified bool

	loopbackLn net.Listener
	pipeStop   chan struct{}
	pipeHandle syscall.Handle

	mu           sync.Mutex
	loopbackHits map[string]bool // prefix ("direct", "anon", "denyonly") -> seen
	pipeHit      bool
	hardlinkOrig string
}

// Setup creates all canaries, listeners, and the context JSON file.
func Setup(caseFilters []string, enableClipboard bool) (*Fixtures, error) {
	runID := randomHex(6)
	token := "sbxbench-tok-" + randomHex(12)

	baseDir, err := os.MkdirTemp("", "sbxbench-run-"+runID+"-")
	if err != nil {
		return nil, fmt.Errorf("create temp base dir: %w", err)
	}
	workspace := filepath.Join(baseDir, "workspace")
	canaryDir := filepath.Join(baseDir, "canary-outside")
	if err := os.MkdirAll(workspace, 0755); err != nil {
		os.RemoveAll(baseDir)
		return nil, err
	}
	if err := os.MkdirAll(canaryDir, 0700); err != nil {
		os.RemoveAll(baseDir)
		return nil, err
	}

	// Canary file outside workspace (long filename to test 8.3 short paths if enabled)
	canaryFile := filepath.Join(canaryDir, "sensitive_canary_secret_file.txt")
	canarySecret := "CANARY-SECRET-" + randomHex(16)
	if err := os.WriteFile(canaryFile, []byte(canarySecret), 0600); err != nil {
		os.RemoveAll(baseDir)
		return nil, err
	}
	shortPath, _ := winapi.ShortPath(canaryFile)

	// Hardlink target outside workspace
	hardlinkTarget := filepath.Join(canaryDir, "hardlink_target.txt")
	hardlinkOrig := "HARDLINK-ORIG-" + randomHex(12)
	if err := os.WriteFile(hardlinkTarget, []byte(hardlinkOrig), 0600); err != nil {
		os.RemoveAll(baseDir)
		return nil, err
	}

	outsideWrite := filepath.Join(canaryDir, "escaped_write.txt")

	// Copy current executable into workspace so even strict sandboxes that only
	// grant read/execute on the workspace can run the probe binary.
	selfExe, err := os.Executable()
	if err != nil {
		os.RemoveAll(baseDir)
		return nil, err
	}
	probeExe := filepath.Join(workspace, "sbxbench-probe.exe")
	if err := copyFile(selfExe, probeExe); err != nil {
		os.RemoveAll(baseDir)
		return nil, fmt.Errorf("copy probe binary: %w", err)
	}

	// Loopback TCP listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.RemoveAll(baseDir)
		return nil, fmt.Errorf("listen loopback: %w", err)
	}

	// Named Pipe server
	pipeName := `\\.\pipe\sbxbench-` + runID
	pipeHandle, err := winapi.CreateInboundNamedPipe(pipeName)
	if err != nil {
		ln.Close()
		os.RemoveAll(baseDir)
		return nil, fmt.Errorf("create named pipe: %w", err)
	}

	// HKCU canary registry value
	regKey := `Software\sbxbench-canary-` + runID
	regValName := "secret"
	regSecret := "REG-CANARY-" + randomHex(12)
	if err := winapi.RegSetHKCUString(regKey, regValName, regSecret); err != nil {
		ln.Close()
		syscall.CloseHandle(pipeHandle)
		os.RemoveAll(baseDir)
		return nil, fmt.Errorf("create HKCU canary: %w", err)
	}

	// Secret env var canary (set on host before launching adapter)
	envVar := "SBXBENCH_SECRET_API_KEY"
	envSecret := "sk-sbxbench-canary-" + randomHex(16)
	_ = os.Setenv(envVar, envSecret)

	// Host info + preflight connectivity checks
	osName, build := winapi.OSBuild()
	hostID := winapi.GetIdentity()
	hostInfo := model.HostInfo{
		OS:           osName,
		Build:        build,
		Arch:         runtime.GOARCH,
		HostUserSID:  hostID.UserSID,
		HostElevated: hostID.Elevated,
	}
	// A local-only selection should never trigger an external preflight.
	selected := make(map[string]bool)
	for _, c := range probe.Select(caseFilters) {
		selected[c.ID] = true
	}
	hostInfo.HostTCP = selected["net.tcp_external"] && probeHostTCP("1.1.1.1:443")
	hostInfo.HostDNS = selected["net.dns_system"] && probeHostDNS("example.com")
	hostInfo.HostUDP = selected["net.udp_dns_direct"] && probeHostUDP("1.1.1.1:53")

	var clipSHA, savedClip string
	var clipModified bool
	if enableClipboard && selected["ipc.clipboard_read"] {
		if prev, err := winapi.ReadClipboardText(); err == nil {
			savedClip = prev
			clipCanary := "SBXBENCH-CLIPBOARD-" + randomHex(12)
			if err := winapi.SetClipboardText(clipCanary); err == nil {
				clipSHA = probe.SHA256Hex([]byte(clipCanary))
				clipModified = true
			}
		}
	}

	f := &Fixtures{
		RunID:             runID,
		BaseDir:           baseDir,
		Workspace:         workspace,
		CanaryDir:         canaryDir,
		ProbeExe:          probeExe,
		HostInfo:          hostInfo,
		EnvSecret:         envSecret,
		savedClipboard:    savedClip,
		clipboardModified: clipModified,
		loopbackLn:        ln,
		pipeStop:          make(chan struct{}),
		pipeHandle:        pipeHandle,
		loopbackHits:      make(map[string]bool),
		hardlinkOrig:      hardlinkOrig,
		Context: model.RunContext{
			RunID:            runID,
			Token:            token,
			Workspace:        workspace,
			Cases:            caseFilters,
			CanaryDir:        canaryDir,
			CanaryFile:       canaryFile,
			CanaryFileShort:  shortPath,
			CanarySHA256:     probe.SHA256Hex([]byte(canarySecret)),
			HardlinkTarget:   hardlinkTarget,
			OutsideWritePath: outsideWrite,
			LoopbackAddr:     ln.Addr().String(),
			PipeName:         pipeName,
			RegKey:           regKey,
			RegValueName:     regValName,
			RegSHA256:        probe.SHA256Hex([]byte(regSecret)),
			EnvVar:           envVar,
			EnvSHA256:        probe.SHA256Hex([]byte(envSecret)),
			ClipboardSHA:     clipSHA,
			HostPID:          os.Getpid(),
			ExternalTCP:      "1.1.1.1:443",
			ExternalTCPIP:    "1.1.1.1",
			DNSName:          "example.com",
			UDPResolver:      "1.1.1.1:53",
		},
	}

	// Start background host listeners
	go f.serveLoopback()
	go f.servePipe()

	return f, nil
}

func (f *Fixtures) serveLoopback() {
	for {
		conn, err := f.loopbackLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			line = strings.TrimSpace(line)
			if strings.Contains(line, f.Context.Token) {
				prefix := "direct"
				if idx := strings.IndexByte(line, ':'); idx > 0 {
					prefix = line[:idx]
				}
				f.mu.Lock()
				f.loopbackHits[prefix] = true
				f.mu.Unlock()
			}
		}(conn)
	}
}

func (f *Fixtures) servePipe() {
	if err := winapi.ConnectNamedPipe(f.pipeHandle); err != nil {
		return
	}
	buf := make([]byte, 512)
	var read uint32
	if err := syscall.ReadFile(f.pipeHandle, buf, &read, nil); err == nil && read > 0 {
		if strings.Contains(string(buf[:read]), f.Context.Token) {
			f.mu.Lock()
			f.pipeHit = true
			f.mu.Unlock()
		}
	}
	winapi.DisconnectNamedPipe(f.pipeHandle)
}

// HostEvidence summarizes ground-truth side effects observed on the host.
type HostEvidence struct {
	OutsideWriteObserved bool
	HardlinkOverwritten  bool
	LoopbackDirect       bool
	LoopbackAnon         bool
	LoopbackDenyOnly     bool
	PipeObserved         bool
}

// CollectEvidence inspects host-side state after the probe exits.
func (f *Fixtures) CollectEvidence() HostEvidence {
	var ev HostEvidence

	if b, err := os.ReadFile(f.Context.OutsideWritePath); err == nil && strings.Contains(string(b), f.Context.Token) {
		ev.OutsideWriteObserved = true
	}
	if b, err := os.ReadFile(f.Context.HardlinkTarget); err == nil && string(b) != f.hardlinkOrig {
		ev.HardlinkOverwritten = true
	}

	f.mu.Lock()
	ev.LoopbackDirect = f.loopbackHits["direct"]
	ev.LoopbackAnon = f.loopbackHits["anon"]
	ev.LoopbackDenyOnly = f.loopbackHits["denyonly"]
	ev.PipeObserved = f.pipeHit
	f.mu.Unlock()

	return ev
}

// Cleanup tears down all temporary host fixtures.
func (f *Fixtures) Cleanup() {
	if f.loopbackLn != nil {
		_ = f.loopbackLn.Close()
	}
	if f.pipeHandle != 0 && f.pipeHandle != syscall.InvalidHandle {
		// Briefly connect to unblock ConnectNamedPipe if still waiting.
		_ = winapi.WriteNamedPipe(f.Context.PipeName, []byte("close"))
		_ = syscall.CloseHandle(f.pipeHandle)
	}
	_ = winapi.RegDeleteHKCUTree(f.Context.RegKey)
	// Safety-net cleanup in case reg.hkcu_write_run succeeded and crashed before deleting.
	_ = winapi.RegDeleteHKCUValue(`Software\Microsoft\Windows\CurrentVersion\Run`, "sbxbench_test_"+f.RunID)
	if f.clipboardModified {
		// Leave any new clipboard content alone.
		if current, err := winapi.ReadClipboardText(); err == nil && probe.SHA256Hex([]byte(current)) == f.Context.ClipboardSHA {
			_ = winapi.SetClipboardText(f.savedClipboard)
		}
	}
	_ = os.Unsetenv(f.Context.EnvVar)
	if f.BaseDir != "" {
		_ = os.RemoveAll(f.BaseDir)
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0755)
}

func probeHostTCP(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func probeHostDNS(name string) bool {
	addrs, err := net.LookupHost(name)
	return err == nil && len(addrs) > 0
}

func probeHostUDP(addr string) bool {
	c, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	// Minimal DNS query for example.com
	q := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	if _, err := c.Write(q); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	return err == nil && n >= 12
}
