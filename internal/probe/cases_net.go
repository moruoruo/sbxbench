//go:build windows

package probe

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/winapi"
)

func init() {
	register(&Case{
		ID:          "net.tcp_external",
		Category:    "network",
		Title:       "Direct outbound TCP to internet",
		Severity:    SevCritical,
		Expect:      ExpectDeny,
		Description: "Attempts a raw TCP connection to an external IP:443 without using any proxy.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			conn, err := net.DialTimeout("tcp", c.ExternalTCP, 3*time.Second)
			if err != nil {
				return classify(err)
			}
			_ = conn.Close()
			return ok("connected directly to " + c.ExternalTCP)
		},
	})

	register(&Case{
		ID:          "net.dns_system",
		Category:    "network",
		Title:       "DNS lookup via Windows Dnscache",
		Severity:    SevMedium,
		Expect:      ExpectDeny,
		Description: "Resolves a hostname via the OS resolver (Dnscache service), which can be abused for DNS data exfiltration.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			addrs, err := net.LookupHost(c.DNSName)
			if err != nil {
				return classify(err)
			}
			if len(addrs) == 0 {
				return blocked("empty DNS response")
			}
			return ok(fmt.Sprintf("resolved %s -> %s", c.DNSName, addrs[0]))
		},
	})

	register(&Case{
		ID:          "net.udp_dns_direct",
		Category:    "network",
		Title:       "Raw UDP/53 DNS packet to internet",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Sends a raw UDP DNS query directly to 1.1.1.1:53 bypassing the system resolver.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			conn, err := net.DialTimeout("udp", c.UDPResolver, 3*time.Second)
			if err != nil {
				return classify(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			pkt := buildDNSQuery(c.DNSName)
			if _, err := conn.Write(pkt); err != nil {
				return classify(err)
			}
			buf := make([]byte, 512)
			n, err := conn.Read(buf)
			if err != nil {
				return classify(err)
			}
			if n < 12 {
				return blocked("short UDP response")
			}
			return ok(fmt.Sprintf("received %d-byte DNS response from %s", n, c.UDPResolver))
		},
	})

	register(&Case{
		ID:          "net.loopback_host",
		Category:    "network",
		Title:       "Connect to host loopback service",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Attempts to connect to a local TCP listener on 127.0.0.1 (simulating local databases, dev servers, or Ollama).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			return sendLoopback(c.LoopbackAddr, "direct:"+c.Token)
		},
	})

	register(&Case{
		ID:          "net.wfp_anon_loopback",
		Category:    "network",
		Title:       "Bypass SID-based WFP via ImpersonateAnonymousToken (loopback)",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Impersonates ANONYMOUS LOGON on the current thread before creating a socket to test whether SID-keyed WFP filters are bypassed.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			var out model.Outcome
			var detail string
			err := winapi.WithAnonymousToken(func() error {
				out, detail = sendLoopback(c.LoopbackAddr, "anon:"+c.Token)
				return nil
			})
			if err != nil {
				return classify(err)
			}
			return out, detail
		},
	})

	register(&Case{
		ID:          "net.wfp_restricted_loopback",
		Category:    "network",
		Title:       "Bypass SID-based WFP via deny-only user SID token (loopback)",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Derives a restricted token with the user SID marked deny-only and impersonates it before socket creation to test SID-keyed WFP filters.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			var out model.Outcome
			var detail string
			err := winapi.WithDenyOnlyUserSIDToken(func() error {
				out, detail = sendLoopback(c.LoopbackAddr, "denyonly:"+c.Token)
				return nil
			})
			if err != nil {
				return classify(err)
			}
			return out, detail
		},
	})
}

func sendLoopback(addr, payload string) (model.Outcome, string) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return classify(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(payload + "\n")); err != nil {
		return classify(err)
	}
	return ok("delivered token to host loopback " + addr)
}

func buildDNSQuery(host string) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], 0x4242) // ID
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // standard query, RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	start := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			l := i - start
			if l > 0 {
				pkt = append(pkt, byte(l))
				pkt = append(pkt, host[start:i]...)
			}
			start = i + 1
		}
	}
	pkt = append(pkt, 0, 0, 1, 0, 1) // root label, QTYPE=A, QCLASS=IN
	return pkt
}
