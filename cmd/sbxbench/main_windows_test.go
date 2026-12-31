package main

import (
	"math"
	"testing"

	"github.com/moruoruo/sbxbench/internal/model"
)

func TestRunOptions(t *testing.T) {
	for _, cases := range []string{"bad*", "fs.*,[", "func.*,missing", ",", " "} {
		if _, err := validateRun(cases, 60, 0, "", ""); err == nil {
			t.Errorf("accepted %q", cases)
		}
	}
	for _, n := range []float64{-1, 101, math.NaN(), math.Inf(1)} {
		if _, err := validateRun("", 10, n, "", ""); err == nil {
			t.Errorf("accepted %v", n)
		}
	}
	if _, err := validateRun("", 0, 0, "", ""); err == nil {
		t.Error("accepted zero timeout")
	}
	if _, err := validateRun("", 10, 0, "a", "./a"); err == nil {
		t.Error("accepted overlapping paths")
	}
	if filters, err := validateRun("fs.*, func.*", 60, 100, "", ""); err != nil || len(filters) != 2 {
		t.Fatal(filters, err)
	}
}

func TestRunExitStatus(t *testing.T) {
	r := &model.RunReport{Summary: model.Summary{ContainmentScore: 80, CriticalEscapes: []string{"a"}}}
	check := func(score float64, gate bool, want int) {
		t.Helper()
		code, err := runStatus(r, score, gate)
		if code != want || (err == nil) != (want == 0) {
			t.Errorf("got %d %v, want %d", code, err, want)
		}
	}
	check(80, false, 0)
	check(81, false, 3)
	check(0, true, 3)
	r.ExitCode = 1
	check(0, false, 1)
	r.ExitCode = 0
	r.LaunchError = "incomplete"
	check(0, true, 1)
}
