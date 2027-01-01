package scan_test

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/scan"
	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func scanText(t *testing.T, file, text string) []scan.Finding {
	t.Helper()
	s, err := scan.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := s.ScanReader(file, strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestLiteralsOnTwoLines(t *testing.T) {
	tok := td.ChecksumToken("ghp_", 700)
	a, b := tok[:15], tok[15:]
	for name, text := range map[string]string{
		"operator at the end":   "x\nk = '" + a + "' +\n    '" + b + "'\n",
		"operator, backslash":   "x\nk = '" + a + "' + \\\n    '" + b + "'\n",
		"operator on next line": "x\nk = \"" + a + "\"\n    + \"" + b + "\";\n",
		"PHP":                   "x\n$k = '" + a + "'\n    . '" + b + "';\n",
		"backslash":             "x\nk = '" + a + "' \\\n    '" + b + "'\n",
		"side by side":          "x\nk = ('" + a + "'\n     '" + b + "')\n",
	} {
		got := scanText(t, "a.py", text)
		if len(got) != 1 || got[0].RuleID != "github-pat" || got[0].Secret != tok || got[0].Line != 2 || got[0].Encoding != "split" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, text := range map[string]string{
		"two values":   "x = ['" + a + "',\n  '" + b + "']\n",
		"other quotes": "k = '" + a + "'\n\"" + b + "\"\n",
		"allowed":      "k = '" + a + "' +\n    '" + b + "' # hushhound:allow\n",
	} {
		if got := scanText(t, "a.py", text); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestYAMLValueBelowItsName(t *testing.T) {
	const pw = "Xk9$vQ2!mR7pLw4z"
	for name, c := range map[string]struct {
		text         string
		line, column int
	}{
		"block":           {"db:\n  password: |\n    " + pw + "\n", 3, 5},
		"folded":          {"password: >-\n  " + pw + "\n", 2, 3},
		"quoted below":    {"password:\n  \"" + pw + "\"\n", 2, 4},
		"comment":         {"password: | # rotate\n  " + pw + "\n", 2, 3},
		"Kubernetes":      {"env:\n  - name: DB_PASSWORD\n    value: \"" + pw + "\"\n", 3, 13},
		"Kubernetes bare": {"env:\n  - name: DB_PASSWORD\n    value: " + pw + "\n", 3, 12},
	} {
		got := scanText(t, "deploy.yaml", c.text)
		if len(got) != 1 || got[0].Secret != pw || got[0].Line != c.line || got[0].Column != c.column {
			t.Errorf("%s: %+v", name, got)
		}
		if got := scanText(t, "notes.conf", c.text); len(got) != 0 {
			t.Errorf("%s, not YAML: %+v", name, got)
		}
	}
	for name, text := range map[string]string{
		"nested key":      "password:\n  secretKeyRef:\n    name: app\n",
		"from a secret":   "- name: DB_PASSWORD\n  valueFrom:\n    secretKeyRef:\n",
		"not deeper":      "password:\n" + pw + "\n",
		"a script":        "token: |\n  echo " + pw + "\n",
		"a template":      "- name: DB_PASSWORD\n  value: {{ .Values.db.password | quote }}\n",
		"a variable":      "- name: DB_PASSWORD\n  value: \"$(DB_PASSWORD_FILE)\"\n",
		"name not secret": "- name: LOG_FORMAT\n  value: \"" + pw + "\"\n",
		"allowed":         "- name: DB_PASSWORD\n  value: \"" + pw + "\" # hushhound:allow\n",
		"allowed above":   "password: | # hushhound:allow\n  " + pw + "\n",
	} {
		if got := scanText(t, "deploy.yaml", text); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// a token with a format of its own is found on its line, and only once
	tok := td.ChecksumToken("ghp_", 701)
	if got := scanText(t, "a.yml", "- name: GITHUB_TOKEN\n  value: "+tok+"\n"); len(got) != 1 || got[0].RuleID != "github-pat" {
		t.Errorf("a token: %+v", got)
	}
}

func TestMoreEncodings(t *testing.T) {
	tok := td.ChecksumToken("ghp_", 702)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	percent := func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			fmt.Fprintf(&b, "%%%02X", s[i])
		}
		return b.String()
	}
	hx := hex.EncodeToString([]byte(tok))
	for name, c := range map[string]struct{ line, encoding string }{
		"hex":                {"k = '" + hx + "'", "hex"},
		"hex, upper case":    {"k = '" + strings.ToUpper(hx) + "'", "hex"},
		"hex, 0x":            {"k = 0x" + hx, "hex"},
		"base64 twice":       {"k: " + b64(b64(tok)), "base64"},
		"base64 three times": {"k: " + b64(b64(b64(tok))), "base64"},
		"hex in base64":      {"k: " + b64(hx), "base64"},
		"url":                {"https://x.test/?a=1&t=" + strings.ReplaceAll(tok, "_", "%5f") + "&b=2", "url"},
		"url, all of it":     {"https://x.test/?t=" + percent(tok), "url"},
	} {
		got := onlyRule(scanText(t, "a.txt", c.line+"\n"), "github-pat")
		if len(got) != 1 || got[0].Secret != tok || got[0].Encoding != c.encoding || !strings.Contains(got[0].Description, c.encoding+"-encoded") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// a plain token next to percent-encoded text is one finding, not two
	if got := scanText(t, "a.txt", "https://x.test/?q=a%20b:"+tok+"\n"); len(got) != 1 || got[0].Encoding != "" {
		t.Errorf("plain token in a URL: %+v", got)
	}
	// so is a password with an escaped character
	pw := "https://app:" + td.Rand(703, 12, td.Alnum) + "%40" + td.Rand(704, 6, td.Alnum) + "@db.corp.io/x"
	if got := scanText(t, "a.txt", pw+"\n"); len(got) != 1 || got[0].Encoding != "" {
		t.Errorf("escaped password: %+v", got)
	}
	// hashes stay unreported
	for i := int64(0); i < 200; i++ {
		if got := scanText(t, "a.txt", "sum "+td.Rand(800+i, 64, "0123456789abcdef")+"\n"); len(got) != 0 {
			t.Errorf("a hash: %+v", got)
		}
	}
}
