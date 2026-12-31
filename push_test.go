package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const noObject = "0000000000000000000000000000000000000000"

func TestPrePushScansOnlyWhatIsNew(t *testing.T) {
	remote, dir := t.TempDir(), gitRepo(t)
	gitIn(t, remote, "init", "-q", "--bare")
	gitIn(t, dir, "remote", "add", "origin", remote)
	head := func() string { return gitIn(t, dir, "rev-parse", "HEAD") }
	put(t, tokenLine(500), dir, "old.py") // at the remote already
	commitAll(t, dir)
	gitIn(t, dir, "push", "-q", "origin", "main")
	old := head()
	chdir(t, dir)
	push := func(line string, args ...string) (int, string, string) {
		t.Helper()
		pipeIn(t, strings.NewReader(line))
		return runCLI(append([]string{"pre-push"}, args...)...)
	}
	put(t, "clean\n", dir, "a.txt")
	commitAll(t, dir)
	if code, out, errs := push("refs/heads/main "+head()+" refs/heads/main "+old+"\n", "origin", remote); code != exitClean {
		t.Errorf("a clean commit: exit %d %s%s", code, out, errs)
	}
	put(t, tokenLine(501), dir, "new.py")
	commitAll(t, dir)
	put(t, "", dir, "new.py") // deleted again: it is pushed all the same
	commitAll(t, dir)
	for name, c := range map[string]struct {
		line string
		args []string
	}{
		"update":            {"refs/heads/main " + head() + " refs/heads/main " + old, []string{"origin", remote}},
		"new branch":        {"refs/heads/x " + head() + " refs/heads/x " + noObject, []string{"origin", remote}},
		"unknown at remote": {"refs/heads/x " + head() + " refs/heads/x " + strings.Repeat("1", 40), []string{"origin", remote}},
		"remote by path":    {"refs/heads/main " + head() + " refs/heads/main " + old, []string{remote, remote}},
		"with a deletion":   {"(delete) " + noObject + " refs/heads/y " + old + "\nrefs/heads/main " + head() + " refs/heads/main " + old, []string{"origin", remote}},
	} {
		code, out, errs := push(c.line+"\n", c.args...)
		if code != exitFindings || !strings.Contains(out, "new.py") || strings.Contains(out, "old.py") || !strings.Contains(errs, "push stopped") {
			t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
		}
	}
	if code, out, errs := push("(delete) "+noObject+" refs/heads/main "+old+"\n", "origin", remote); code != exitClean {
		t.Errorf("deleting a branch: exit %d %s%s", code, out, errs)
	}
	if code, _, _ := push("", "origin", remote); code != exitClean {
		t.Error("nothing to push")
	}
	for _, bad := range []string{"nonsense\n", "refs/heads/main --output=x refs/heads/main " + old + "\n"} {
		if code, _, errs := push(bad, "origin", remote); code != exitError || errs == "" {
			t.Errorf("%q: exit %d, stderr %q", bad, code, errs)
		}
	}
	if code, _, _ := push("", "a", "b", "c"); code != exitError {
		t.Error("three arguments")
	}
}

// The whole way: git runs the installed hook, which stops a push and lets a clean one through.
func TestPrePushHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a hushhound on git's PATH")
	}
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(bin, "hushhound"), ".").CombinedOutput(); err != nil {
		t.Skipf("cannot build: %v %s", err, out)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	remote, dir := t.TempDir(), gitRepo(t)
	gitIn(t, remote, "init", "-q", "--bare")
	gitIn(t, dir, "remote", "add", "origin", remote)
	if code, _, errs := runCLI("install-hook", "--pre-push", dir); code != exitClean {
		t.Fatalf("install-hook --pre-push: %s", errs)
	}
	if code, out, _ := runCLI("install-hook", "--pre-push", dir); code != exitClean {
		t.Errorf("a second time: exit %d %s", code, out)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git", "hooks", "pre-commit")); err == nil {
		t.Error("--pre-push installed a pre-commit hook as well")
	}
	push := func() (string, error) {
		out, err := exec.Command("git", "-C", dir, "push", "origin", "main").CombinedOutput()
		return string(out), err
	}
	put(t, "clean\n", dir, "a.txt")
	commitAll(t, dir)
	if out, err := push(); err != nil {
		t.Fatalf("a clean push: %v %s", err, out)
	}
	put(t, tokenLine(502), dir, "b.py")
	commitAll(t, dir)
	if out, err := push(); err == nil || !strings.Contains(out, "push stopped") {
		t.Errorf("a push with a key: %v %s", err, out)
	}
}
