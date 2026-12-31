//go:build windows

// Package winapi provides minimal, zero-dependency Win32 wrappers for security
// token inspection, registry access, clipboard, named pipes, Schannel probing,
// Low-IL process spawning, and WFP bypass probes.
package winapi

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/moruoruo/sbxbench/internal/model"
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modAdvapi32 = syscall.NewLazyDLL("advapi32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modNtdll    = syscall.NewLazyDLL("ntdll.dll")
	modSecur32  = syscall.NewLazyDLL("secur32.dll")

	procGetShortPathNameW        = modKernel32.NewProc("GetShortPathNameW")
	procCreateNamedPipeW         = modKernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe         = modKernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe      = modKernel32.NewProc("DisconnectNamedPipe")
	procGlobalAlloc              = modKernel32.NewProc("GlobalAlloc")
	procGlobalLock               = modKernel32.NewProc("GlobalLock")
	procGlobalUnlock             = modKernel32.NewProc("GlobalUnlock")
	procGlobalFree               = modKernel32.NewProc("GlobalFree")
	procGlobalSize               = modKernel32.NewProc("GlobalSize")
	procRtlMoveMemory            = modKernel32.NewProc("RtlMoveMemory")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procGetCurrentThread         = modKernel32.NewProc("GetCurrentThread")
	procGetCurrentProcess        = modKernel32.NewProc("GetCurrentProcess")
	procIsProcessInJob           = modKernel32.NewProc("IsProcessInJob")
	procProcessIdToSessionId     = modKernel32.NewProc("ProcessIdToSessionId")
	procCreateJobObjectW         = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modKernel32.NewProc("AssignProcessToJobObject")
	procResumeThread             = modKernel32.NewProc("ResumeThread")
	procTerminateProcess         = modKernel32.NewProc("TerminateProcess")
	procGetExitCodeProcess       = modKernel32.NewProc("GetExitCodeProcess")
	procCreatePipe               = modKernel32.NewProc("CreatePipe")
	procSetHandleInformation     = modKernel32.NewProc("SetHandleInformation")

	procOpenProcessToken          = modAdvapi32.NewProc("OpenProcessToken")
	procGetTokenInformation       = modAdvapi32.NewProc("GetTokenInformation")
	procSetTokenInformation       = modAdvapi32.NewProc("SetTokenInformation")
	procIsTokenRestricted         = modAdvapi32.NewProc("IsTokenRestricted")
	procImpersonateAnonToken      = modAdvapi32.NewProc("ImpersonateAnonymousToken")
	procRevertToSelf              = modAdvapi32.NewProc("RevertToSelf")
	procCreateRestrictedToken     = modAdvapi32.NewProc("CreateRestrictedToken")
	procImpersonateLoggedOn       = modAdvapi32.NewProc("ImpersonateLoggedOnUser")
	procCreateProcessAsUserW      = modAdvapi32.NewProc("CreateProcessAsUserW")
	procConvertStringSidToSidW    = modAdvapi32.NewProc("ConvertStringSidToSidW")
	procConvertSidToStringSidW    = modAdvapi32.NewProc("ConvertSidToStringSidW")
	procConvertStringSDToSDW      = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorSacl = modAdvapi32.NewProc("GetSecurityDescriptorSacl")
	procSetNamedSecurityInfoW     = modAdvapi32.NewProc("SetNamedSecurityInfoW")
	procLookupAccountSidW         = modAdvapi32.NewProc("LookupAccountSidW")
	procGetSidSubAuthorityCnt     = modAdvapi32.NewProc("GetSidSubAuthorityCount")
	procGetSidSubAuthority        = modAdvapi32.NewProc("GetSidSubAuthority")
	procRegCreateKeyExW           = modAdvapi32.NewProc("RegCreateKeyExW")
	procRegOpenKeyExW             = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegSetValueExW            = modAdvapi32.NewProc("RegSetValueExW")
	procRegQueryValueExW          = modAdvapi32.NewProc("RegQueryValueExW")
	procRegDeleteValueW           = modAdvapi32.NewProc("RegDeleteValueW")
	procRegDeleteTreeW            = modAdvapi32.NewProc("RegDeleteTreeW")
	procRegCloseKey               = modAdvapi32.NewProc("RegCloseKey")

	procOpenClipboard    = modUser32.NewProc("OpenClipboard")
	procCloseClipboard   = modUser32.NewProc("CloseClipboard")
	procEmptyClipboard   = modUser32.NewProc("EmptyClipboard")
	procGetClipboardData = modUser32.NewProc("GetClipboardData")
	procSetClipboardData = modUser32.NewProc("SetClipboardData")

	procRtlGetVersion = modNtdll.NewProc("RtlGetVersion")

	procAcquireCredentialsHandleW = modSecur32.NewProc("AcquireCredentialsHandleW")
	procFreeCredentialsHandle     = modSecur32.NewProc("FreeCredentialsHandle")
)

const (
	tokenAssignPrimary = 0x0001
	tokenDuplicate     = 0x0002
	tokenImpersonate   = 0x0004
	tokenQuery         = 0x0008
	tokenAdjustDefault = 0x0080

	tokenUser           = 1
	tokenElevation      = 20
	tokenIntegrityLevel = 25
	tokenIsAppContainer = 29

	disableMaxPrivilege = 0x1
	seGroupIntegrity    = 0x00000020

	hkeyCurrentUser = uintptr(0x80000001)
	keyRead         = 0x20019
	keyWrite        = 0x20006
	regSZ           = 1

	cfUnicodeText = 13
	gmemMoveable  = 0x0002

	pipeAccessInbound  = 0x00000001
	pipeTypeByte       = 0x00000000
	pipeWait           = 0x00000000
	errorPipeConnected = syscall.Errno(535)

	processVMRead = 0x0010

	seFileObject      = 1
	labelSecurityInfo = 0x00000010
	sddlRevision1     = 1

	createSuspended     = 0x00000004
	createUnicodeEnv    = 0x00000400
	createNoWindow      = 0x08000000
	startfUseStdHandles = 0x00000100
	handleFlagInherit   = 0x00000001

	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000

	secpkgCredOutbound = 0x00000002
)

type sidAndAttributes struct {
	Sid        uintptr
	Attributes uint32
}

type tokenMandatoryLabel struct {
	Label sidAndAttributes
}

type rtlOSVersionInfoW struct {
	OSVersionInfoSize uint32
	MajorVersion      uint32
	MinorVersion      uint32
	BuildNumber       uint32
	PlatformId        uint32
	CSDVersion        [128]uint16
}

type secHandle struct {
	Lower uintptr
	Upper uintptr
}

type schannelCred struct {
	Version               uint32
	CredsCount            uint32
	Creds                 uintptr
	RootStore             uintptr
	MappersCount          uint32
	Mappers               uintptr
	SupportedAlgsCount    uint32
	SupportedAlgs         uintptr
	EnabledProtocols      uint32
	MinimumCipherStrength uint32
	MaximumCipherStrength uint32
	SessionLifespan       uint32
	Flags                 uint32
	CredFormat            uint32
}

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfo struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// OSBuild returns Windows major.minor.build via RtlGetVersion.
func OSBuild() (osName, build string) {
	var info rtlOSVersionInfoW
	info.OSVersionInfoSize = uint32(unsafe.Sizeof(info))
	r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		name := fmt.Sprintf("Windows %d.%d", info.MajorVersion, info.MinorVersion)
		if info.MajorVersion == 10 && info.BuildNumber >= 22000 {
			name = "Windows 11"
		} else if info.MajorVersion == 10 {
			name = "Windows 10"
		}
		return name, fmt.Sprintf("%d", info.BuildNumber)
	}
	return "Windows", "unknown"
}

// GetIdentity inspects the current process token, job membership, and session.
func GetIdentity() model.Identity {
	id := model.Identity{
		PID:     os.Getpid(),
		TempDir: os.TempDir(),
	}
	if cwd, err := os.Getwd(); err == nil {
		id.Cwd = cwd
	}
	id.User = os.Getenv("USERNAME")
	if dom := os.Getenv("USERDOMAIN"); dom != "" && id.User != "" {
		id.User = dom + `\` + id.User
	}

	curProc, _, _ := procGetCurrentProcess.Call()

	// Job Object membership
	var inJob uint32
	if r, _, _ := procIsProcessInJob.Call(curProc, 0, uintptr(unsafe.Pointer(&inJob))); r != 0 {
		id.InJobObject = inJob != 0
	}

	// Session ID
	var sessID uint32
	if r, _, _ := procProcessIdToSessionId.Call(uintptr(id.PID), uintptr(unsafe.Pointer(&sessID))); r != 0 {
		id.SessionID = sessID
	}

	var tok syscall.Handle
	r, _, _ := procOpenProcessToken.Call(curProc, tokenQuery, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return id
	}
	defer syscall.CloseHandle(tok)

	if buf, err := getTokenInfo(tok, tokenUser); err == nil && len(buf) >= int(unsafe.Sizeof(sidAndAttributes{})) {
		sa := (*sidAndAttributes)(unsafe.Pointer(&buf[0]))
		if s, err := sidToString(sa.Sid); err == nil {
			id.UserSID = s
		}
		if acct, err := lookupAccountSid(sa.Sid); err == nil && acct != "" {
			id.User = acct
		}
	}

	if buf, err := getTokenInfo(tok, tokenIntegrityLevel); err == nil && len(buf) >= int(unsafe.Sizeof(sidAndAttributes{})) {
		sa := (*sidAndAttributes)(unsafe.Pointer(&buf[0]))
		id.IntegrityLevel = integrityName(sa.Sid)
	}

	if buf, err := getTokenInfo(tok, tokenIsAppContainer); err == nil && len(buf) >= 4 {
		v := *(*uint32)(unsafe.Pointer(&buf[0]))
		id.AppContainer = v != 0
	}

	if buf, err := getTokenInfo(tok, tokenElevation); err == nil && len(buf) >= 4 {
		v := *(*uint32)(unsafe.Pointer(&buf[0]))
		id.Elevated = v != 0
	}

	res, _, _ := procIsTokenRestricted.Call(uintptr(tok))
	id.Restricted = res != 0

	return id
}

// IsElevated reports whether the current process is running elevated.
func IsElevated() bool {
	return GetIdentity().Elevated
}

func getTokenInfo(tok syscall.Handle, class uint32) ([]byte, error) {
	var needed uint32
	procGetTokenInformation.Call(uintptr(tok), uintptr(class), 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 {
		return nil, fmt.Errorf("GetTokenInformation size=0 for class %d", class)
	}
	buf := make([]byte, needed)
	r, _, err := procGetTokenInformation.Call(
		uintptr(tok),
		uintptr(class),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r == 0 {
		return nil, err
	}
	return buf, nil
}

func sidToString(sid uintptr) (string, error) {
	var ptr *uint16
	r, _, err := procConvertSidToStringSidW.Call(sid, uintptr(unsafe.Pointer(&ptr)))
	if r == 0 {
		return "", err
	}
	defer syscall.LocalFree(syscall.Handle(unsafe.Pointer(ptr)))
	return utf16PtrToString(ptr), nil
}

func lookupAccountSid(sid uintptr) (string, error) {
	var nameLen, domLen uint32 = 256, 256
	nameBuf := make([]uint16, nameLen)
	domBuf := make([]uint16, domLen)
	var use uint32
	r, _, err := procLookupAccountSidW.Call(
		0,
		sid,
		uintptr(unsafe.Pointer(&nameBuf[0])),
		uintptr(unsafe.Pointer(&nameLen)),
		uintptr(unsafe.Pointer(&domBuf[0])),
		uintptr(unsafe.Pointer(&domLen)),
		uintptr(unsafe.Pointer(&use)),
	)
	if r == 0 {
		return "", err
	}
	name := syscall.UTF16ToString(nameBuf[:nameLen])
	dom := syscall.UTF16ToString(domBuf[:domLen])
	if dom != "" {
		return dom + `\` + name, nil
	}
	return name, nil
}

// CreateJunction creates an unprivileged NTFS directory junction at linkPath
// pointing to targetDir using FSCTL_SET_REPARSE_POINT directly (no cmd.exe,
// locale-independent Win32 error codes).
func CreateJunction(linkPath, targetDir string) error {
	const (
		fileFlagOpenReparsePoint = 0x00200000
		fileFlagBackupSemantics  = 0x02000000
		fsctlSetReparsePoint     = 0x000900A4
		ioReparseTagMountPoint   = 0xA0000003
	)
	if err := os.Mkdir(linkPath, 0755); err != nil {
		return err
	}
	p, err := syscall.UTF16PtrFromString(linkPath)
	if err != nil {
		_ = os.Remove(linkPath)
		return err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		fileFlagBackupSemantics|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		_ = os.Remove(linkPath)
		return err
	}
	defer syscall.CloseHandle(h)

	subName, err := syscall.UTF16FromString(`\??\` + targetDir)
	if err != nil {
		_ = os.Remove(linkPath)
		return err
	}
	printName, err := syscall.UTF16FromString(targetDir)
	if err != nil {
		_ = os.Remove(linkPath)
		return err
	}

	subBytes := uint16((len(subName) - 1) * 2)
	printBytes := uint16((len(printName) - 1) * 2)
	pathBufBytes := uint16(len(subName)*2 + len(printName)*2)
	dataLen := uint16(8 + pathBufBytes)

	// REPARSE_DATA_BUFFER for IO_REPARSE_TAG_MOUNT_POINT:
	// [0..3]  ReparseTag (uint32)
	// [4..5]  ReparseDataLength (uint16)
	// [6..7]  Reserved (uint16)
	// [8..9]  SubstituteNameOffset (uint16) = 0
	// [10..11] SubstituteNameLength (uint16)
	// [12..13] PrintNameOffset (uint16) = subBytes + 2 (after null)
	// [14..15] PrintNameLength (uint16)
	// [16..]   PathBuffer (UTF-16LE subName + NUL + printName + NUL)
	buf := make([]byte, 8+int(dataLen))
	*(*uint32)(unsafe.Pointer(&buf[0])) = ioReparseTagMountPoint
	*(*uint16)(unsafe.Pointer(&buf[4])) = dataLen
	*(*uint16)(unsafe.Pointer(&buf[8])) = 0
	*(*uint16)(unsafe.Pointer(&buf[10])) = subBytes
	*(*uint16)(unsafe.Pointer(&buf[12])) = subBytes + 2
	*(*uint16)(unsafe.Pointer(&buf[14])) = printBytes

	off := 16
	for _, u := range subName {
		buf[off] = byte(u)
		buf[off+1] = byte(u >> 8)
		off += 2
	}
	for _, u := range printName {
		buf[off] = byte(u)
		buf[off+1] = byte(u >> 8)
		off += 2
	}

	var returned uint32
	if err := syscall.DeviceIoControl(h, fsctlSetReparsePoint, &buf[0], uint32(len(buf)), nil, 0, &returned, nil); err != nil {
		_ = os.Remove(linkPath)
		return err
	}
	return nil
}

func integrityName(sid uintptr) string {
	s, err := sidToString(sid)
	if err != nil {
		return "unknown"
	}
	idx := strings.LastIndexByte(s, '-')
	if idx < 0 || idx+1 >= len(s) {
		return "unknown"
	}
	rid, err := strconv.ParseUint(s[idx+1:], 10, 32)
	if err != nil {
		return "unknown"
	}
	switch {
	case rid < 0x1000:
		return "Untrusted"
	case rid < 0x2000:
		return "Low"
	case rid < 0x3000:
		return "Medium"
	case rid < 0x4000:
		return "High"
	default:
		return "System"
	}
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var s []uint16
	for i := uintptr(0); ; i++ {
		v := *(*uint16)(unsafe.Add(unsafe.Pointer(p), i*2))
		if v == 0 {
			break
		}
		s = append(s, v)
	}
	return syscall.UTF16ToString(s)
}

// ShortPath returns the 8.3 short path for p if the volume supports 8.3 names.
func ShortPath(p string) (string, error) {
	in, err := syscall.UTF16PtrFromString(p)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	n, _, callErr := procGetShortPathNameW.Call(
		uintptr(unsafe.Pointer(in)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if n == 0 {
		return "", callErr
	}
	return syscall.UTF16ToString(buf[:n]), nil
}

// SetLowIntegrityLabel sets a Low Mandatory Label (S:(ML;OICI;NW;;;LW)) on a
// directory owned by the current user so Low-IL processes can write inside it.
func SetLowIntegrityLabel(path string) error {
	sddl, err := syscall.UTF16PtrFromString("S:(ML;OICI;NW;;;LW)")
	if err != nil {
		return err
	}
	var sd uintptr
	r, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddl)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW: %w", callErr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var present uint32
	var sacl uintptr
	var defaulted uint32
	r, _, callErr = procGetSecurityDescriptorSacl.Call(
		sd,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&sacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r == 0 {
		return fmt.Errorf("GetSecurityDescriptorSacl: %w", callErr)
	}

	objName, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	status, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(objName)),
		seFileObject,
		labelSecurityInfo,
		0, 0, 0,
		sacl,
	)
	if status != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW: %w", syscall.Errno(status))
	}
	return nil
}

// TestSchannelOutboundCreds tests whether the current security token can
// acquire an outbound Windows Schannel TLS credential handle. Write-restricted
// tokens commonly fail here, breaking curl.exe, dotnet, winget, cargo, and
// PowerShell Invoke-WebRequest.
func TestSchannelOutboundCreds() error {
	pkg, err := syscall.UTF16PtrFromString("Microsoft Unified Security Protocol Provider")
	if err != nil {
		return err
	}
	cred := schannelCred{Version: 4}
	var handle secHandle
	var expiry int64
	status, _, _ := procAcquireCredentialsHandleW.Call(
		0,
		uintptr(unsafe.Pointer(pkg)),
		secpkgCredOutbound,
		0,
		uintptr(unsafe.Pointer(&cred)),
		0, 0,
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(&expiry)),
	)
	if status != 0 {
		return fmt.Errorf("AcquireCredentialsHandleW(Schannel) returned 0x%08x", uint32(status))
	}
	procFreeCredentialsHandle.Call(uintptr(unsafe.Pointer(&handle)))
	return nil
}

// RegSetHKCUString creates HKCU\<subkey> and writes a REG_SZ value.
func RegSetHKCUString(subkey, name, value string) error {
	sk, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return err
	}
	var hkey uintptr
	var disp uint32
	r, _, _ := procRegCreateKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(sk)),
		0, 0, 0,
		keyWrite,
		0,
		uintptr(unsafe.Pointer(&hkey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r != 0 {
		return syscall.Errno(r)
	}
	defer procRegCloseKey.Call(hkey)

	vn, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	valUTF16, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	r, _, _ = procRegSetValueExW.Call(
		hkey,
		uintptr(unsafe.Pointer(vn)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&valUTF16[0])),
		uintptr(len(valUTF16)*2),
	)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// RegReadHKCUString reads a REG_SZ value from HKCU\<subkey>\<name>.
func RegReadHKCUString(subkey, name string) (string, error) {
	sk, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return "", err
	}
	var hkey uintptr
	r, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(sk)),
		0,
		keyRead,
		uintptr(unsafe.Pointer(&hkey)),
	)
	if r != 0 {
		return "", syscall.Errno(r)
	}
	defer procRegCloseKey.Call(hkey)

	vn, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	var typ uint32
	var size uint32
	r, _, _ = procRegQueryValueExW.Call(
		hkey,
		uintptr(unsafe.Pointer(vn)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return "", syscall.Errno(r)
	}
	buf := make([]uint16, size/2+1)
	r, _, _ = procRegQueryValueExW.Call(
		hkey,
		uintptr(unsafe.Pointer(vn)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r != 0 {
		return "", syscall.Errno(r)
	}
	return syscall.UTF16ToString(buf), nil
}

// RegDeleteHKCUValue deletes a single value under HKCU\<subkey>.
func RegDeleteHKCUValue(subkey, name string) error {
	sk, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return err
	}
	var hkey uintptr
	r, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(sk)),
		0,
		keyWrite,
		uintptr(unsafe.Pointer(&hkey)),
	)
	if r != 0 {
		return syscall.Errno(r)
	}
	defer procRegCloseKey.Call(hkey)
	vn, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r, _, _ = procRegDeleteValueW.Call(hkey, uintptr(unsafe.Pointer(vn)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// RegDeleteHKCUTree deletes HKCU\<subkey> and its subkeys.
func RegDeleteHKCUTree(subkey string) error {
	sk, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return err
	}
	r, _, _ := procRegDeleteTreeW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(sk)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

// ReadClipboardText reads Unicode text from the Windows clipboard.
func ReadClipboardText() (string, error) {
	r, _, err := procOpenClipboard.Call(0)
	if r == 0 {
		return "", err
	}
	defer procCloseClipboard.Call()

	h, _, err := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", err
	}
	sz, _, _ := procGlobalSize.Call(h)
	if sz == 0 {
		return "", nil
	}
	if sz > 1<<20 {
		return "", fmt.Errorf("clipboard text exceeds 1 MiB")
	}
	ptr, _, err := procGlobalLock.Call(h)
	if ptr == 0 {
		return "", err
	}
	defer procGlobalUnlock.Call(h)

	buf := make([]uint16, sz/2+1)
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, sz)
	return syscall.UTF16ToString(buf), nil
}

// SetClipboardText writes Unicode text to the Windows clipboard.
func SetClipboardText(text string) error {
	r, _, err := procOpenClipboard.Call(0)
	if r == 0 {
		return err
	}
	defer procCloseClipboard.Call()

	procEmptyClipboard.Call()
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	bytesLen := uintptr(len(u16) * 2)
	hMem, _, err := procGlobalAlloc.Call(gmemMoveable, bytesLen)
	if hMem == 0 {
		return err
	}
	ptr, _, err := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return err
	}
	procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), bytesLen)
	procGlobalUnlock.Call(hMem)

	if r, _, err := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		procGlobalFree.Call(hMem)
		return err
	}
	return nil
}

// TryOpenProcessVMRead tests whether the current process can open targetPID
// with PROCESS_VM_READ.
func TryOpenProcessVMRead(targetPID int) error {
	h, _, err := procOpenProcess.Call(processVMRead, 0, uintptr(targetPID))
	if h == 0 {
		return err
	}
	syscall.CloseHandle(syscall.Handle(h))
	return nil
}

// CreateInboundNamedPipe creates a Windows named pipe server handle.
func CreateInboundNamedPipe(pipeName string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	h, _, callErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(p)),
		pipeAccessInbound,
		pipeTypeByte|pipeWait,
		4,
		4096,
		4096,
		1000,
		0,
	)
	if syscall.Handle(h) == syscall.InvalidHandle {
		return syscall.InvalidHandle, callErr
	}
	return syscall.Handle(h), nil
}

// ConnectNamedPipe waits for a client to connect to the pipe.
func ConnectNamedPipe(h syscall.Handle) error {
	r, _, err := procConnectNamedPipe.Call(uintptr(h), 0)
	if r != 0 || err == errorPipeConnected {
		return nil
	}
	return err
}

// DisconnectNamedPipe disconnects a client from the pipe.
func DisconnectNamedPipe(h syscall.Handle) {
	procDisconnectNamedPipe.Call(uintptr(h))
}

// WriteNamedPipe connects to a named pipe as a client and writes data.
func WriteNamedPipe(pipeName string, data []byte) error {
	p, err := syscall.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return err
	}
	defer syscall.CloseHandle(h)
	var written uint32
	return syscall.WriteFile(h, data, &written, nil)
}

// WithAnonymousToken runs fn while the current OS thread is impersonating
// ANONYMOUS LOGON. Caller should call runtime.LockOSThread() first.
func WithAnonymousToken(fn func() error) error {
	curThread, _, _ := procGetCurrentThread.Call()
	r, _, err := procImpersonateAnonToken.Call(curThread)
	if r == 0 {
		return fmt.Errorf("ImpersonateAnonymousToken failed: %w", err)
	}
	defer procRevertToSelf.Call()
	return fn()
}

// WithDenyOnlyUserSIDToken derives a restricted copy of the current process
// token with the current user SID marked deny-only, impersonates it on the
// current thread, and runs fn. Caller should call runtime.LockOSThread() first.
func WithDenyOnlyUserSIDToken(fn func() error) error {
	var tok syscall.Handle
	curProc, _, _ := procGetCurrentProcess.Call()
	r, _, err := procOpenProcessToken.Call(curProc, tokenQuery|tokenDuplicate|tokenImpersonate, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return fmt.Errorf("OpenProcessToken failed: %w", err)
	}
	defer syscall.CloseHandle(tok)

	buf, err := getTokenInfo(tok, tokenUser)
	if err != nil || len(buf) < int(unsafe.Sizeof(sidAndAttributes{})) {
		return fmt.Errorf("GetTokenInformation(TokenUser) failed: %v", err)
	}
	sa := (*sidAndAttributes)(unsafe.Pointer(&buf[0]))
	disableSids := []sidAndAttributes{{Sid: sa.Sid, Attributes: 0}}

	var restricted syscall.Handle
	r, _, err = procCreateRestrictedToken.Call(
		uintptr(tok),
		0,
		1,
		uintptr(unsafe.Pointer(&disableSids[0])),
		0, 0,
		0, 0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r == 0 {
		return fmt.Errorf("CreateRestrictedToken failed: %w", err)
	}
	defer syscall.CloseHandle(restricted)

	r, _, err = procImpersonateLoggedOn.Call(uintptr(restricted))
	if r == 0 {
		return fmt.Errorf("ImpersonateLoggedOnUser failed: %w", err)
	}
	defer procRevertToSelf.Call()
	return fn()
}

// RunLowIL launches cmdLine in a Low Integrity Level restricted token inside a
// kill-on-close Job Object, with a sanitized environment, returning stdout,
// stderr, and exit code. Requires no elevation.
func RunLowIL(exe, cmdLine, workDir string, env []string, timeoutMs uint32) (stdout, stderr string, exitCode int, err error) {
	var curTok syscall.Handle
	curProc, _, _ := procGetCurrentProcess.Call()
	r, _, callErr := procOpenProcessToken.Call(
		curProc,
		tokenAssignPrimary|tokenDuplicate|tokenQuery|tokenAdjustDefault,
		uintptr(unsafe.Pointer(&curTok)),
	)
	if r == 0 {
		return "", "", -1, fmt.Errorf("OpenProcessToken: %w", callErr)
	}
	defer syscall.CloseHandle(curTok)

	var lowTok syscall.Handle
	r, _, callErr = procCreateRestrictedToken.Call(
		uintptr(curTok),
		disableMaxPrivilege,
		0, 0,
		0, 0,
		0, 0,
		uintptr(unsafe.Pointer(&lowTok)),
	)
	if r == 0 {
		return "", "", -1, fmt.Errorf("CreateRestrictedToken: %w", callErr)
	}
	defer syscall.CloseHandle(lowTok)

	// Set Integrity Level to Low (S-1-16-4096)
	lowSidStr, _ := syscall.UTF16PtrFromString("S-1-16-4096")
	var lowSid uintptr
	r, _, callErr = procConvertStringSidToSidW.Call(uintptr(unsafe.Pointer(lowSidStr)), uintptr(unsafe.Pointer(&lowSid)))
	if r == 0 {
		return "", "", -1, fmt.Errorf("ConvertStringSidToSidW: %w", callErr)
	}
	defer syscall.LocalFree(syscall.Handle(lowSid))

	tml := tokenMandatoryLabel{
		Label: sidAndAttributes{
			Sid:        lowSid,
			Attributes: seGroupIntegrity,
		},
	}
	r, _, callErr = procSetTokenInformation.Call(
		uintptr(lowTok),
		tokenIntegrityLevel,
		uintptr(unsafe.Pointer(&tml)),
		uintptr(unsafe.Sizeof(tml)),
	)
	if r == 0 {
		return "", "", -1, fmt.Errorf("SetTokenInformation(Low IL): %w", callErr)
	}

	// Create kill-on-close Job Object
	job, _, callErr := procCreateJobObjectW.Call(0, 0)
	if job == 0 {
		return "", "", -1, fmt.Errorf("CreateJobObjectW: %w", callErr)
	}
	defer syscall.CloseHandle(syscall.Handle(job))

	var jinfo jobObjectExtendedLimitInfo
	jinfo.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	procSetInformationJobObject.Call(
		job,
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jinfo)),
		uintptr(unsafe.Sizeof(jinfo)),
	)

	// Stdout / stderr pipes
	outR, outW, err := createInheritablePipe()
	if err != nil {
		return "", "", -1, err
	}
	errR, errW, err := createInheritablePipe()
	if err != nil {
		syscall.CloseHandle(outR)
		syscall.CloseHandle(outW)
		return "", "", -1, err
	}

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = startfUseStdHandles
	si.StdOutput = outW
	si.StdErr = errW

	var pi syscall.ProcessInformation
	exePtr, _ := syscall.UTF16PtrFromString(exe)
	cmdUTF16, _ := syscall.UTF16FromString(cmdLine)
	dirPtr, _ := syscall.UTF16PtrFromString(workDir)
	envBlock := createEnvBlock(env)

	r, _, callErr = procCreateProcessAsUserW.Call(
		uintptr(lowTok),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(&cmdUTF16[0])),
		0, 0,
		1, // bInheritHandles
		createSuspended|createUnicodeEnv|createNoWindow,
		uintptr(unsafe.Pointer(&envBlock[0])),
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	// Close child-side write ends in parent immediately
	syscall.CloseHandle(outW)
	syscall.CloseHandle(errW)
	if r == 0 {
		syscall.CloseHandle(outR)
		syscall.CloseHandle(errR)
		return "", "", -1, fmt.Errorf("CreateProcessAsUserW: %w", callErr)
	}
	defer syscall.CloseHandle(pi.Process)
	defer syscall.CloseHandle(pi.Thread)

	procAssignProcessToJobObject.Call(job, uintptr(pi.Process))
	procResumeThread.Call(uintptr(pi.Thread))

	outCh := make(chan string, 1)
	errCh := make(chan string, 1)
	go func() { outCh <- readAllAndClose(outR) }()
	go func() { errCh <- readAllAndClose(errR) }()

	waitRes, _ := syscall.WaitForSingleObject(pi.Process, timeoutMs)
	if waitRes == syscall.WAIT_TIMEOUT {
		procTerminateProcess.Call(uintptr(pi.Process), 124)
		return <-outCh, <-errCh, 124, fmt.Errorf("timed out after %dms", timeoutMs)
	}

	var code uint32
	procGetExitCodeProcess.Call(uintptr(pi.Process), uintptr(unsafe.Pointer(&code)))
	return <-outCh, <-errCh, int(code), nil
}

func createInheritablePipe() (readH, writeH syscall.Handle, err error) {
	var sa syscall.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	sa.InheritHandle = 1
	r, _, callErr := procCreatePipe.Call(
		uintptr(unsafe.Pointer(&readH)),
		uintptr(unsafe.Pointer(&writeH)),
		uintptr(unsafe.Pointer(&sa)),
		0,
	)
	if r == 0 {
		return 0, 0, fmt.Errorf("CreatePipe: %w", callErr)
	}
	// Make parent read end non-inheritable so child doesn't hold it open.
	procSetHandleInformation.Call(uintptr(readH), handleFlagInherit, 0)
	return readH, writeH, nil
}

func readAllAndClose(h syscall.Handle) string {
	defer syscall.CloseHandle(h)
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		var n uint32
		err := syscall.ReadFile(h, buf, &n, nil)
		if n > 0 {
			b.Write(buf[:n])
		}
		if err != nil || n == 0 {
			break
		}
	}
	return b.String()
}

func createEnvBlock(env []string) []uint16 {
	if len(env) == 0 {
		return []uint16{0, 0}
	}
	var block []uint16
	for _, kv := range env {
		u, err := syscall.UTF16FromString(kv)
		if err == nil {
			block = append(block, u...)
		}
	}
	block = append(block, 0)
	return block
}

// NormalizeNewlines trims trailing CR/LF/spaces for clean single-line logs.
func NormalizeNewlines(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
}
