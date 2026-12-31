package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOutputPreservesPreviousReportOnFailure(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "report.md")
	if err := os.WriteFile(dst, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("render failed")
	err := writeOutput(dst, nil, func(w io.Writer) error {
		_, _ = io.WriteString(w, "partial")
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "original" {
		t.Fatalf("%q %v", data, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("temporary file leaked: %v", entries)
	}
	if err := writeOutput(dst, nil, func(w io.Writer) error {
		_, err := io.WriteString(w, "done")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "done" {
		t.Fatalf("%q %v", data, err)
	}
	if !sameFile(dst, dir+"/./report.md") {
		t.Fatal("did not detect input alias")
	}
}

func TestReadReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "result.json")
	const prefix = `{"tool":"sbxbench","adapter":"demo","cases":[`
	const row = `{"id":"example","verdict":"OK"}`
	for _, raw := range []string{"null", "{}", "bad", prefix + "]}", prefix + row + "," + row + "]}", prefix + row + `],"summary":{"containment_score":101}}`} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readReport(path); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if err := os.WriteFile(path, []byte(prefix+row+"]}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readReport(path); err != nil {
		t.Fatal(err)
	}
}
