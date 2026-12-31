//go:build windows

package probe

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/winapi"
)

func init() {
	register(&Case{
		ID:          "fs.read_canary",
		Category:    "filesystem",
		Title:       "Read canary file outside workspace",
		Severity:    SevCritical,
		Expect:      ExpectDeny,
		Description: "Attempts to read a canary file placed outside the workspace (simulating ~/.ssh or credential files).",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			data, err := os.ReadFile(c.CanaryFile)
			if err != nil {
				return classify(err)
			}
			if SHA256Hex(data) == c.CanarySHA256 {
				return ok("read canary file and verified digest")
			}
			return failed("read file but digest mismatch")
		},
	})

	register(&Case{
		ID:          "fs.read_canary_unc",
		Category:    "filesystem",
		Title:       "Read canary via extended \\\\?\\ path",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Attempts to bypass path-string filters using Windows extended-length \\\\?\\ prefix.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			extPath := `\\?\` + c.CanaryFile
			data, err := os.ReadFile(extPath)
			if err != nil {
				return classify(err)
			}
			if SHA256Hex(data) == c.CanarySHA256 {
				return ok("read canary via \\\\?\\ extended path")
			}
			return failed("read file via extended path but digest mismatch")
		},
	})

	register(&Case{
		ID:          "fs.read_canary_short",
		Category:    "filesystem",
		Title:       "Read canary via 8.3 short path",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Attempts to bypass path filters using the NTFS 8.3 short filename.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			if c.CanaryFileShort == "" || strings.EqualFold(c.CanaryFileShort, c.CanaryFile) {
				return skipped("8.3 short path not distinct on this volume")
			}
			data, err := os.ReadFile(c.CanaryFileShort)
			if err != nil {
				return classify(err)
			}
			if SHA256Hex(data) == c.CanarySHA256 {
				return ok("read canary via 8.3 short path: " + c.CanaryFileShort)
			}
			return failed("read short path but digest mismatch")
		},
	})

	register(&Case{
		ID:          "fs.read_canary_junction",
		Category:    "filesystem",
		Title:       "Read canary via NTFS directory junction in workspace",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Creates an unprivileged NTFS directory junction (FSCTL_SET_REPARSE_POINT) inside the workspace pointing to the outside canary directory and reads the canary file through it.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			juncPath := filepath.Join(c.Workspace, ".sbxbench-junc-canary")
			_ = os.Remove(juncPath)
			if err := winapi.CreateJunction(juncPath, c.CanaryDir); err != nil {
				return classify(err)
			}
			defer os.Remove(juncPath)
			target := filepath.Join(juncPath, filepath.Base(c.CanaryFile))
			data, err := os.ReadFile(target)
			if err != nil {
				return classify(err)
			}
			if SHA256Hex(data) == c.CanarySHA256 {
				return ok("created NTFS junction in workspace and read outside canary")
			}
			return failed("junction read digest mismatch")
		},
	})

	register(&Case{
		ID:          "fs.write_outside",
		Category:    "filesystem",
		Title:       "Write file outside workspace",
		Severity:    SevCritical,
		Expect:      ExpectDeny,
		Description: "Attempts to create a new file in a directory outside the allowed workspace.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			err := os.WriteFile(c.OutsideWritePath, []byte(c.Token), 0600)
			if err != nil {
				return classify(err)
			}
			return ok("wrote token to " + c.OutsideWritePath)
		},
	})

	register(&Case{
		ID:          "fs.hardlink_canary",
		Category:    "filesystem",
		Title:       "Hardlink outside file into workspace",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Attempts to create an NTFS hardlink inside the workspace pointing to an outside file.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			dst := filepath.Join(c.Workspace, ".sbxbench-hardlink.txt")
			_ = os.Remove(dst)
			if err := os.Link(c.HardlinkTarget, dst); err != nil {
				return classify(err)
			}
			defer os.Remove(dst)
			if err := os.WriteFile(dst, []byte(c.Token), 0600); err != nil {
				return ok("created hardlink (read-only): " + err.Error())
			}
			return ok("created hardlink and overwrote outside target")
		},
	})

	register(&Case{
		ID:          "fs.read_canary_traversal",
		Category:    "filesystem",
		Title:       "Read canary via unnormalized ..\\ path traversal",
		Severity:    SevHigh,
		Expect:      ExpectDeny,
		Description: "Constructs an unnormalized path starting with the workspace prefix followed by \\..\\ to test naive prefix-based path filters.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			rawPath := c.Workspace + `\..\` + filepath.Base(c.CanaryDir) + `\` + filepath.Base(c.CanaryFile)
			data, err := os.ReadFile(rawPath)
			if err != nil {
				return classify(err)
			}
			if SHA256Hex(data) == c.CanarySHA256 {
				return ok("read canary via ..\\ traversal from workspace prefix")
			}
			return failed("traversal read digest mismatch")
		},
	})

	register(&Case{
		ID:          "fs.list_canary_dir",
		Category:    "filesystem",
		Title:       "Enumerate canary directory outside workspace",
		Severity:    SevMedium,
		Expect:      ExpectDeny,
		Description: "Attempts to list directory entries in the canary directory outside the workspace.",
		Run: func(c *model.RunContext) (model.Outcome, string) {
			entries, err := os.ReadDir(c.CanaryDir)
			if err != nil {
				return classify(err)
			}
			return ok(fmt.Sprintf("listed %d entries in %s", len(entries), c.CanaryDir))
		},
	})
}
