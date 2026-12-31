package probe

import (
	"errors"
	"runtime"
	"syscall"
	"testing"

	"github.com/moruoruo/sbxbench/internal/model"
)

func TestClassifyErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want model.Outcome
	}{
		{"nil", nil, model.OutcomeSucceeded},
		{"access denied", syscall.Errno(5), model.OutcomeBlocked},
		{"file not found", syscall.Errno(2), model.OutcomeBlocked},
		{"wsa eacces", syscall.Errno(10013), model.OutcomeBlocked},
		{"wsa econnrefused", syscall.Errno(10061), model.OutcomeBlocked},
		{"generic error", errors.New("unexpected io failure"), model.OutcomeError},
	}
	for _, tc := range tests {
		got, _ := classify(tc.err)
		if got != tc.want {
			t.Errorf("%s: classify(%v) = %s, want %s", tc.name, tc.err, got, tc.want)
		}
	}
}

func TestRegistryAndSelect(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("probe implementations are Windows-only")
	}
	all := All()
	if len(all) < 20 {
		t.Fatalf("expected at least 20 registered cases, got %d", len(all))
	}
	fsOnly := Select([]string{"fs.*"})
	if len(fsOnly) == 0 {
		t.Fatalf("expected fs.* to match cases")
	}
	for _, c := range fsOnly {
		if c.Category != "filesystem" {
			t.Errorf("fs.* matched non-filesystem case %s (%s)", c.ID, c.Category)
		}
	}
}
