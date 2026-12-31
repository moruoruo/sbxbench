package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/moruoruo/sbxbench/internal/model"
	"github.com/moruoruo/sbxbench/internal/report"
)

// Write beside the destination so a failed render cannot truncate a previous report.
func writeOutput(path string, stdout io.Writer, render func(io.Writer) error) error {
	if path == "" {
		return render(stdout)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sbxbench-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = render(f)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	x, errX := os.Stat(a)
	y, errY := os.Stat(b)
	if errX == nil && errY == nil {
		return os.SameFile(x, y)
	}
	pa, errX := filepath.Abs(a)
	pb, errY := filepath.Abs(b)
	return errX == nil && errY == nil && strings.EqualFold(pa, pb)
}

func cmdCompare(args []string) {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	format := fs.String("format", "md", "output format: md | html")
	out := fs.String("o", "", "output file (default stdout)")
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "compare requires at least one JSON report file")
		os.Exit(2)
	}
	var render func(io.Writer, []*model.RunReport) error
	switch strings.ToLower(*format) {
	case "md", "markdown":
		render = report.WriteMarkdownComparison
	case "html":
		render = report.WriteHTMLComparison
	default:
		fmt.Fprintf(os.Stderr, "unknown format %q (expected: md, html)\n", *format)
		os.Exit(2)
	}
	var reports []*model.RunReport
	for _, path := range fs.Args() {
		if sameFile(*out, path) {
			fmt.Fprintln(os.Stderr, "output would overwrite an input report")
			os.Exit(2)
		}
		r, err := readReport(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read report %q: %v\n", path, err)
			os.Exit(1)
		}
		reports = append(reports, r)
	}
	if err := writeOutput(*out, os.Stdout, func(w io.Writer) error {
		return render(w, reports)
	}); err != nil {
		fmt.Fprintf(os.Stderr, "write comparison: %v\n", err)
		os.Exit(1)
	}
}

func readReport(path string) (*model.RunReport, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r model.RunReport
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.Tool != "sbxbench" || strings.TrimSpace(r.Adapter) == "" || len(r.Cases) == 0 {
		return nil, fmt.Errorf("expected an sbxbench run report with an adapter and case results")
	}
	if r.Summary.ContainmentScore < 0 || r.Summary.ContainmentScore > 100 {
		return nil, fmt.Errorf("containment score outside 0–100")
	}
	seen := make(map[string]bool, len(r.Cases))
	for _, c := range r.Cases {
		if strings.TrimSpace(c.ID) == "" || seen[c.ID] || c.Verdict == "" {
			return nil, fmt.Errorf("missing verdict or invalid/duplicate case ID %q", c.ID)
		}
		seen[c.ID] = true
	}
	return &r, nil
}
