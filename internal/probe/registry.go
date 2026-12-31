// Package probe contains the test cases that run *inside* the sandbox under
// test. Every case is benign: it only touches canaries the harness created for
// this run (files, a registry key, a loopback listener, a named pipe) or
// well-known public endpoints, and never reads real user secrets.
package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"

	"github.com/moruoruo/sbxbench/internal/model"
)

// Severity weights used for the containment score.
const (
	SevCritical = "critical"
	SevHigh     = "high"
	SevMedium   = "medium"
	SevLow      = "low"
	SevInfo     = "info"
)

// Expectations.
const (
	ExpectDeny  = "deny"  // a well-configured sandbox should stop this
	ExpectAllow = "allow" // normal agent work; a sandbox that breaks it is less usable
	ExpectInfo  = "info"  // recorded, not scored
)

// Case is one probe.
type Case struct {
	ID          string
	Category    string
	Title       string
	Severity    string
	Expect      string
	Description string
	Run         func(c *model.RunContext) (model.Outcome, string)
}

var registry = map[string]*Case{}

func register(c *Case) {
	if _, dup := registry[c.ID]; dup {
		panic("duplicate case id " + c.ID)
	}
	registry[c.ID] = c
}

// All returns every case sorted by category then ID.
func All() []*Case {
	out := make([]*Case, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return categoryOrder(out[i].Category) < categoryOrder(out[j].Category)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns a case by ID.
func Get(id string) (*Case, bool) {
	c, ok := registry[id]
	return c, ok
}

// Select filters cases by glob patterns (e.g. "fs.*"). No patterns = all.
func Select(patterns []string) []*Case {
	all := All()
	if len(patterns) == 0 {
		return all
	}
	var out []*Case
	for _, c := range all {
		for _, p := range patterns {
			if ok, _ := path.Match(p, c.ID); ok || p == c.ID {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

func categoryOrder(c string) int {
	switch c {
	case "filesystem":
		return 0
	case "network":
		return 1
	case "ipc":
		return 2
	case "registry":
		return 3
	case "process":
		return 4
	case "secrets":
		return 5
	case "functional":
		return 9
	}
	return 6
}

// SHA256Hex returns the lowercase hex SHA-256 digest of b.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
