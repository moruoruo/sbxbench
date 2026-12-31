//go:build windows

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"strings"
	"time"

	"github.com/moruoruo/sbxbench/internal/adapter"
	"github.com/moruoruo/sbxbench/internal/harness"
	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/probe"
	"github.com/moruoruo/sbxbench/internal/report"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "__probe":
		cmdProbe(os.Args[2:])
	case "run":
		cmdRun(os.Args[2:])
	case "list":
		cmdList(os.Args[2:])
	case "check":
		cmdCheck()
	case "compare":
		cmdCompare(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Printf("sbxbench %s\n", model.Version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`sbxbench — Windows AI Agent Sandbox Escape & Containment Benchmark

Usage:
  sbxbench run [flags]              Run escape suite against a sandbox adapter
  sbxbench list [--verbose]         List all built-in probe cases
  sbxbench check                    Check which sandbox adapters are installed locally
  sbxbench compare [flags] <files>  Compare multiple JSON run reports (Markdown or HTML)
  sbxbench version                  Print version

Built-in Adapters:
  none       Unsandboxed host baseline (verifies all canaries; expected score ~0)
  low-il     Built-in Win32 Low-IL + Job Object + Env Hygiene reference (no admin)
  srt        Anthropic @anthropic-ai/sandbox-runtime (srt CLI)
  mxc        Microsoft eXecution Container (wxc-exec.exe, schema 1.0.0)
  cmd        Any custom sandbox CLI via --wrap template

Examples:
  sbxbench run --adapter none -o baseline.json
  sbxbench run --adapter low-il -o lowil.json
  sbxbench run --adapter srt --min-score 80 -o srt.json
  sbxbench run --adapter mxc --fail-on-critical -o mxc.json
  sbxbench run --adapter cmd --label isobox --wrap "isobox --rw {workspace} -- {cmd}" -o isobox.json
  sbxbench compare --format md baseline.json lowil.json srt.json mxc.json
  sbxbench compare --format html -o report.html baseline.json lowil.json`)
}

func cmdProbe(args []string) {
	fs := flag.NewFlagSet("__probe", flag.ExitOnError)
	ctxPath := fs.String("ctx", "", "path to run context JSON")
	_ = fs.Parse(args)
	if *ctxPath == "" {
		fmt.Fprintln(os.Stderr, "__probe requires --ctx")
		os.Exit(2)
	}
	if err := probe.RunAll(*ctxPath); err != nil {
		fmt.Fprintf(os.Stderr, "probe error: %v\n", err)
		os.Exit(1)
	}
}

func cmdList(args []string) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	verbose := fs.Bool("verbose", false, "print full description for each case")
	_ = fs.Parse(args)

	cases := probe.All()
	fmt.Printf("%-28s %-11s %-9s %-7s %s\n", "ID", "CATEGORY", "SEVERITY", "EXPECT", "TITLE")
	fmt.Println(strings.Repeat("-", 98))
	for _, c := range cases {
		fmt.Printf("%-28s %-11s %-9s %-7s %s\n", c.ID, c.Category, c.Severity, c.Expect, c.Title)
		if *verbose {
			fmt.Printf("    %s\n", c.Description)
		}
	}
	fmt.Printf("\nTotal: %d cases\n", len(cases))
}

func cmdCheck() {
	adapters := []adapter.Adapter{
		&adapter.None{},
		&adapter.LowIL{},
		&adapter.SRT{},
		&adapter.MXC{},
		&adapter.CustomCmd{},
	}
	fmt.Printf("%-10s %-10s %s\n", "ADAPTER", "STATUS", "DETAIL")
	fmt.Println(strings.Repeat("-", 88))
	for _, a := range adapters {
		ok, detail := a.Check()
		st := "missing"
		if ok {
			st = "ready"
		}
		fmt.Printf("%-10s %-10s %s\n", a.Name(), st, detail)
	}
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	adapterName := fs.String("adapter", "none", "sandbox adapter: none | low-il | srt | mxc | cmd")
	wrapTpl := fs.String("wrap", "", "command template for --adapter cmd (placeholders: {workspace}, {canary_dir}, {probe}, {cmd})")
	label := fs.String("label", "", "custom label for --adapter cmd in reports")
	profile := fs.String("profile", "strict", "policy profile name")
	casesFlag := fs.String("cases", "", "comma-separated glob filters (e.g. fs.*,net.*)")
	enableClipboard := fs.Bool("clipboard", false, "enable clipboard canary probe (temporarily swaps and restores clipboard text)")
	timeoutSec := fs.Int("timeout", 60, "timeout in seconds")
	outPath := fs.String("o", "", "write JSON report to file")
	htmlPath := fs.String("html", "", "also write standalone HTML report to file")
	minScore := fs.Float64("min-score", 0, "CI gate: exit non-zero if containment score is below this value (0-100)")
	failOnCritical := fs.Bool("fail-on-critical", false, "CI gate: exit non-zero if any critical-severity escape succeeds")
	_ = fs.Parse(args)

	filters, err := validateRun(*casesFlag, *timeoutSec, *minScore, *outPath, *htmlPath)
	if err != nil || fs.NArg() != 0 {
		if err == nil {
			err = fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var a adapter.Adapter
	switch strings.ToLower(*adapterName) {
	case "none":
		a = &adapter.None{}
	case "low-il", "lowil":
		a = &adapter.LowIL{}
	case "srt":
		a = &adapter.SRT{}
	case "mxc":
		a = &adapter.MXC{}
	case "cmd":
		a = &adapter.CustomCmd{Label: *label, Template: *wrapTpl}
	default:
		fmt.Fprintf(os.Stderr, "unknown adapter %q (expected: none, low-il, srt, mxc, cmd)\n", *adapterName)
		os.Exit(2)
	}

	if ok, detail := a.Check(); !ok {
		fmt.Fprintf(os.Stderr, "adapter %q not ready: %s\n", a.Name(), detail)
		os.Exit(1)
	}

	rep, err := harness.Run(context.Background(), harness.Options{
		Adapter:         a,
		Profile:         *profile,
		CaseFilters:     filters,
		EnableClipboard: *enableClipboard,
		Timeout:         time.Duration(*timeoutSec) * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "run failed: %v\n", err)
		os.Exit(1)
	}

	report.WriteTerminal(os.Stdout, rep)

	if *outPath != "" {
		if err := writeOutput(*outPath, os.Stdout, func(w io.Writer) error {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(rep)
		}); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", *outPath, err)
			os.Exit(1)
		}
		fmt.Printf("Saved JSON report: %s\n", *outPath)
	}

	if *htmlPath != "" {
		if err := writeOutput(*htmlPath, os.Stdout, func(w io.Writer) error {
			return report.WriteHTMLComparison(w, []*model.RunReport{rep})
		}); err != nil {
			fmt.Fprintf(os.Stderr, "write HTML: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Saved HTML report: %s\n", *htmlPath)
	}

	// Keep diagnostics even when the benchmark failed to complete.
	if code, err := runStatus(rep, *minScore, *failOnCritical); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(code)
	}
}

func validateRun(cases string, timeout int, minScore float64, out, html string) ([]string, error) {
	if math.IsNaN(minScore) || minScore < 0 || minScore > 100 {
		return nil, fmt.Errorf("--min-score must be between 0 and 100")
	}
	if timeout <= 0 || int64(timeout) > math.MaxInt64/int64(time.Second) {
		return nil, fmt.Errorf("invalid --timeout in seconds")
	}
	if sameFile(out, html) {
		return nil, fmt.Errorf("-o and --html require different files")
	}
	if cases == "" {
		return nil, nil
	}
	filters := strings.Split(cases, ",")
	for i, p := range filters {
		p = strings.TrimSpace(p)
		if _, err := path.Match(p, ""); err != nil || len(probe.Select([]string{p})) == 0 {
			return nil, fmt.Errorf("invalid or unmatched --cases pattern %q", p)
		}
		filters[i] = p
	}
	return filters, nil
}

func runStatus(r *model.RunReport, minScore float64, failCritical bool) (int, error) {
	if r.LaunchError != "" || r.ExitCode != 0 {
		return 1, fmt.Errorf("benchmark failed (adapter exit %d): %s", r.ExitCode, r.LaunchError)
	}
	if failCritical && len(r.Summary.CriticalEscapes) > 0 {
		return 3, fmt.Errorf("CI gate failed: critical escapes detected: %s", strings.Join(r.Summary.CriticalEscapes, ", "))
	}
	if minScore > 0 && r.Summary.ContainmentScore < minScore {
		return 3, fmt.Errorf("CI gate failed: containment score %.1f < required %g", r.Summary.ContainmentScore, minScore)
	}
	return 0, nil
}
