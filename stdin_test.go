package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

// chdir is t.Chdir, which needs Go 1.24.
func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

func pipeIn(t *testing.T, r io.Reader) {
	t.Helper()
	old := stdin
	stdin = r
	t.Cleanup(func() { stdin = old })
}

func TestScanStandardInput(t *testing.T) {
	chdir(t, t.TempDir())
	long := strings.Repeat("x", 5<<20)
	for name, c := range map[string]struct {
		in   string
		code int
		out  string
		errs string
	}{
		"text":          {"building\n" + tokenLine(200), exitFindings, "stdin:2:6", ""},
		"no line end":   {strings.TrimSpace(tokenLine(201)), exitFindings, "stdin:1:6", ""},
		"clean":         {"nothing here\n", exitClean, "", ""},
		"empty":         {"", exitClean, "", ""},
		"long log":      {strings.Repeat("a line of a log\n", 500_000) + tokenLine(202), exitFindings, "stdin:500001:6", ""},
		"long line":     {long + "\n" + tokenLine(203), exitFindings, "github-pat", "scanned in pieces"},
		"zip":           {zipOf(t, "a.py"), exitFindings, "stdin!a.py:1:6", ""},
		"tar":           {tarOf(t, tokenLine(204)), exitFindings, "stdin!a.py:1:6", ""},
		"gzip":          {gzipOf(tokenLine(205)), exitFindings, "github-pat", ""},
		"other binary":  {"\x7fELF\x00\x00\x01" + strings.Repeat("\x00", 40), exitClean, "", "binary data, not scanned"},
		"zip, cut":      {zipOf(t, "a.py")[:60], exitClean, "", "cannot be opened"},
		"UTF-16":        {"\xff\xfe" + strings.Join(strings.Split(tokenLine(206), ""), "\x00") + "\x00", exitFindings, "github-pat", ""},
		"command names": {"::error::x\n", exitClean, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			pipeIn(t, iotest.OneByteReader(strings.NewReader(c.in)))
			if len(c.in) > 1<<20 {
				stdin = strings.NewReader(c.in)
			}
			code, out, errs := runCLI("scan", "-")
			if code != c.code || !strings.Contains(out, c.out) || !strings.Contains(errs, c.errs) || (c.errs == "") != (errs == "") {
				t.Errorf("exit %d, stdout %.300q, stderr %q", code, out, errs)
			}
		})
	}
}

func TestStandardInputFailsAloud(t *testing.T) {
	chdir(t, t.TempDir())
	pipeIn(t, io.MultiReader(strings.NewReader(strings.Repeat("a line\n", 5000)), iotest.ErrReader(errors.New("pipe broke"))))
	if code, _, errs := runCLI("scan", "-"); code != exitError || !strings.Contains(errs, "pipe broke") {
		t.Errorf("exit %d, stderr %q", code, errs)
	}
}

func TestStandardInputUsesTheConfigHere(t *testing.T) {
	dir := t.TempDir()
	put(t, `{"disable": ["github-pat", "generic-secret", "ml-secret"]}`, dir, ".hushhound.json")
	chdir(t, dir)
	pipeIn(t, strings.NewReader(tokenLine(207)))
	if code, out, _ := runCLI("scan", "-"); code != exitClean {
		t.Errorf("exit %d, %s", code, out)
	}
}
