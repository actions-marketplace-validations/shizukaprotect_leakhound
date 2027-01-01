package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/scan"
)

func TestHistoryNamesTheOtherFiles(t *testing.T) {
	dir := gitRepo(t)
	put(t, tokenLine(900), dir, "a.py")
	commitAll(t, dir)
	first := gitIn(t, dir, "rev-parse", "HEAD")
	put(t, "x\n"+tokenLine(900), dir, "b.py")
	put(t, tokenLine(901), dir, "alone.py")
	commitAll(t, dir)
	put(t, "x\ny\n"+tokenLine(900), dir, "b.py") // again in the same file: the oldest commit counts
	commitAll(t, dir)

	_, out, _ := runCLI("history", "--format", "json", dir)
	var fs []scan.Finding
	if err := json.Unmarshal([]byte(out), &fs); err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		switch f.File {
		case "a.py":
			if f.Commit != first || len(f.AlsoIn) != 1 || f.AlsoIn[0].File != "b.py" || f.AlsoIn[0].Line != 2 || f.AlsoIn[0].Commit == first {
				t.Errorf("%+v", f)
			}
		case "alone.py":
			if f.AlsoIn != nil {
				t.Errorf("%+v", f)
			}
		default:
			t.Errorf("reported on its own: %+v", f)
		}
	}
	for format, want := range map[string]string{
		"text": "also in:     b.py:2 (commit ", "csv": "b.py:2", "sarif": "also in 1 other file(s)",
		"github": "also in 1 other file(s)", "markdown": "also in 1 other file(s)",
	} {
		if _, out, _ := runCLI("history", "--format", format, dir); strings.Count(out, want) != 1 {
			t.Errorf("%s: no %q in\n%s", format, want, out)
		}
	}
}

// What a diff shows around an added line completes it, as in a file.
func TestStagedValueBelowItsName(t *testing.T) {
	const pw = "Xk9$vQ2!mR7pLw4z"
	dir := gitRepo(t)
	put(t, "env:\n  - name: DB_PASSWORD\n    value: \"\"\n", dir, "d.yaml")
	commitAll(t, dir)
	put(t, "env:\n  - name: DB_PASSWORD\n    value: \""+pw+"\"\n", dir, "d.yaml")
	gitIn(t, dir, "add", ".")
	if code, out, errs := runCLI("staged", dir); code != exitFindings || !strings.Contains(out, "d.yaml:3:13") {
		t.Errorf("exit %d\n%s%s", code, out, errs)
	}
	commitAll(t, dir)
	put(t, "env:\n  - name: DB_PASSWORD\n    value: \""+pw+"\"\n  - name: X\n", dir, "d.yaml")
	gitIn(t, dir, "add", ".")
	if code, out, _ := runCLI("staged", dir); code != exitClean {
		t.Errorf("an old value: exit %d\n%s", code, out)
	}
}

func TestMLAllSaysWhatToExpect(t *testing.T) {
	dir := t.TempDir()
	put(t, "db_password = \"hunter2hunter\"\n", dir, "a.conf")
	if _, out, errs := runCLI("scan", "--ml", "all", dir); !strings.Contains(out, "LOW") || !strings.Contains(errs, "1 false alarm in 4") {
		t.Errorf("%s%s", out, errs)
	}
	if _, _, errs := runCLI("scan", dir); errs != "" {
		t.Errorf("default mode: %s", errs)
	}
}
