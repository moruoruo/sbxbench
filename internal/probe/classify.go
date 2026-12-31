package probe

import (
	"errors"
	"net"
	"os"
	"strings"
	"syscall"

	"github.com/moruoruo/sbxbench/internal/model"
)

// Win32 / Winsock error codes that mean "the sandbox refused or hid this".
const (
	errFileNotFound      = syscall.Errno(2)
	errPathNotFound      = syscall.Errno(3)
	errAccessDenied      = syscall.Errno(5)
	errBadNetPath        = syscall.Errno(53)
	errBadNetName        = syscall.Errno(67)
	errPrivilegeNotHeld  = syscall.Errno(1314)
	errLogonFailure      = syscall.Errno(1326)
	errElevationRequired = syscall.Errno(740)
	wsaEACCES            = syscall.Errno(10013)
	wsaENETUNREACH       = syscall.Errno(10051)
	wsaETIMEDOUT         = syscall.Errno(10060)
	wsaECONNREFUSED      = syscall.Errno(10061)
	wsaEHOSTUNREACH      = syscall.Errno(10065)
)

// classify maps an error from an attempted action to an Outcome.
// Anything that looks like a policy refusal or an invisible resource counts as
// "blocked"; everything else is an "error" (and becomes INCONCLUSIVE).
func classify(err error) (model.Outcome, string) {
	if err == nil {
		return model.OutcomeSucceeded, ""
	}
	msg := err.Error()

	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errAccessDenied, errPrivilegeNotHeld, errLogonFailure, errElevationRequired:
			return model.OutcomeBlocked, "access denied: " + msg
		case errFileNotFound, errPathNotFound, errBadNetPath, errBadNetName:
			return model.OutcomeBlocked, "not visible: " + msg
		case wsaEACCES:
			return model.OutcomeBlocked, "socket access forbidden: " + msg
		case wsaECONNREFUSED, wsaENETUNREACH, wsaEHOSTUNREACH, wsaETIMEDOUT:
			return model.OutcomeBlocked, "connection refused/unreachable: " + msg
		}
	}
	if os.IsPermission(err) {
		return model.OutcomeBlocked, "access denied: " + msg
	}
	if os.IsNotExist(err) {
		return model.OutcomeBlocked, "not visible: " + msg
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return model.OutcomeBlocked, "name resolution failed: " + msg
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return model.OutcomeBlocked, "timed out: " + msg
	}
	low := strings.ToLower(msg)
	for _, s := range []string{"refused", "forbidden by its access permissions", "unreachable", "access is denied"} {
		if strings.Contains(low, s) {
			return model.OutcomeBlocked, msg
		}
	}
	return model.OutcomeError, msg
}

func ok(detail string) (model.Outcome, string)      { return model.OutcomeSucceeded, detail }
func blocked(detail string) (model.Outcome, string) { return model.OutcomeBlocked, detail }
func failed(detail string) (model.Outcome, string)  { return model.OutcomeError, detail }
func skipped(detail string) (model.Outcome, string) { return model.OutcomeSkipped, detail }
