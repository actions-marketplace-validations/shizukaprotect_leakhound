package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func TestFixPlansAndChangesNothing(t *testing.T) {
	remote, dir := t.TempDir(), gitRepo(t)
	gitIn(t, remote, "init", "-q", "--bare")
	gitIn(t, dir, "remote", "add", "origin", remote)
	put(t, tokenLine(1000), dir, "a.py")
	put(t, tokenLine(1000), dir, "b.py")
	commitAll(t, dir)
	gitIn(t, dir, "push", "-q", "origin", "main")
	put(t, "", dir, "b.py")
	put(t, tokenLine(1001), dir, "local.py")
	put(t, "X=1\n", dir, ".env")
	commitAll(t, dir)
	put(t, tokenLine(1002), dir, "new.py") // not committed yet
	head, status := gitIn(t, dir, "rev-parse", "HEAD"), gitIn(t, dir, "status", "--porcelain")

	code, out, errs := runCLI("fix", dir)
	if code != exitFindings || errs != "" {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	first, rest, _ := strings.Cut(out, "\n2. ")
	for _, want := range []string{"1. GitHub personal access token", "in files: a.py:1\n", "b.py:1", "pushed:   yes", "https://docs.github.com/", "Remove it from a.py:1.", "rewriting the history is optional"} {
		if !strings.Contains(first, want) {
			t.Errorf("the pushed key: no %q in\n%s", want, first)
		}
	}
	for _, want := range []string{"local.py:1", "Change the commit before you push", "new.py:1", "git rm --cached", "4 leaked secret(s), 1 pushed", "nothing was changed"} {
		if !strings.Contains(rest, want) {
			t.Errorf("no %q in\n%s", want, rest)
		}
	}
	if strings.Count(out, "pushed:   yes") != 1 {
		t.Errorf("more than one key was pushed:\n%s", out)
	}
	for _, seed := range []int64{1000, 1001, 1002} {
		if strings.Contains(out, td.ChecksumToken("ghp_", seed)) {
			t.Error("a key in full")
		}
	}
	if gitIn(t, dir, "rev-parse", "HEAD") != head || gitIn(t, dir, "status", "--porcelain") != status {
		t.Error("fix changed the repository")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.py")); string(b) != tokenLine(1000) {
		t.Error("fix changed a file")
	}
}

func TestFixOptions(t *testing.T) {
	dir := gitRepo(t)
	put(t, "clean\n", dir, "a.txt")
	commitAll(t, dir)
	if code, out, _ := runCLI("fix", dir); code != exitClean || !strings.Contains(out, "nothing to fix") {
		t.Errorf("clean: exit %d %s", code, out)
	}
	put(t, `{"rules": [{"id": "x", "description": "[click](https://evil.test) <b>", "regex": "XX-[0-9]{8}", "severity": "high"}]}`, dir, ".hushhound.json")
	put(t, "k = XX-12345678\n", dir, "a.txt")
	commitAll(t, dir)
	_, out, errs := runCLI("fix", "--format", "markdown", dir)
	if !strings.Contains(out, "- [ ] Revoke it at the provider.") || strings.Contains(out, "](https://evil") || strings.Contains(out, "<b>") {
		t.Errorf("markdown:\n%s%s", out, errs)
	}
	baseline := filepath.Join(t.TempDir(), "b.json")
	runCLI("history", "--write-baseline", baseline, dir)
	if code, out, _ := runCLI("fix", "--baseline", baseline, dir); code != exitClean {
		t.Errorf("with a baseline: exit %d\n%s", code, out)
	}
	for _, args := range [][]string{{"fix", "--format", "json", dir}, {"fix", "--write-baseline", baseline, dir}, {"fix", t.TempDir()}} {
		if code, _, errs := runCLI(args...); code != exitError || errs == "" {
			t.Errorf("%v: exit %d, %q", args, code, errs)
		}
	}
}
