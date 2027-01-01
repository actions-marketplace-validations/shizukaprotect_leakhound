package fix

import (
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func find(t *testing.T, seed int64, commit string) scan.Finding {
	t.Helper()
	s, err := scan.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	fs := s.ScanLine("a.py", 1, "k = '"+td.ChecksumToken("ghp_", seed)+"'")
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	fs[0].Commit = commit
	return fs[0]
}

func TestUrgentFirst(t *testing.T) {
	local, pushed, live, old := find(t, 1, "c1"), find(t, 2, "c2"), find(t, 3, ""), find(t, 4, "c2")
	live.Verification, live.VerifiedBy, live.Severity = "live", "api.github.com", rules.High
	old.Verification, old.VerifiedBy, old.Severity = "rejected", "api.github.com", rules.Medium
	asked := 0
	leaks := Group([]scan.Finding{local, pushed, live, old}, func(c string) bool { asked++; return c == "c2" })
	if len(leaks) != 4 || leaks[0].Verification != "live" || leaks[1].Same() != pushed.Same() || leaks[2].Verification != "rejected" || leaks[3].Same() != local.Same() {
		t.Fatalf("%+v", leaks)
	}
	if asked != 2 {
		t.Errorf("git was asked %d times about two commits", asked)
	}
	var b strings.Builder
	if err := Text(&b, leaks, false); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "LIVE: api.github.com accepted this key") || !strings.Contains(out, "4 leaked secret(s), 2 pushed, 1 live") || !strings.Contains(out, "refuses this key") {
		t.Error(out)
	}
}
