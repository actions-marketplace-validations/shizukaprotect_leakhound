package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	td "github.com/shizukaprotect/hushhound/internal/testdata"
)

func callTool(t *testing.T, dir, tool string, input map[string]any, args ...string) (code int, reason, errs string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"session_id": "x", "cwd": dir, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
	if err != nil {
		t.Fatal(err)
	}
	pipeIn(t, strings.NewReader(string(b)))
	code, out, errs := runCLI(append([]string{"agent-hook"}, args...)...)
	if out == "" {
		return code, "", errs
	}
	var got struct {
		Out struct {
			Event    string `json:"hookEventName"`
			Decision string `json:"permissionDecision"`
			Reason   string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Out.Event != "PreToolUse" || got.Out.Decision != "deny" {
		t.Fatalf("answer: %v %s", err, out)
	}
	return code, got.Out.Reason, errs
}

func TestAgentHook(t *testing.T) {
	dir := gitRepo(t)
	put(t, ".env\nsecrets/\n", dir, ".gitignore")
	put(t, `{"allow": {"paths": ["docs/"]}}`, dir, ".hushhound.json")
	tok, other := td.ChecksumToken("ghp_", 400), td.ChecksumToken("ghp_", 401)
	at := func(p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }
	for name, c := range map[string]struct {
		tool  string
		input map[string]any
		deny  bool
	}{
		"write":                  {"Write", map[string]any{"file_path": at("src/a.py"), "content": "k = '" + tok + "'\n"}, true},
		"write, relative":        {"Write", map[string]any{"file_path": "a.py", "content": "k = '" + tok + "'\n"}, true},
		"clean":                  {"Write", map[string]any{"file_path": at("a.py"), "content": "k = os.environ['K']\n"}, false},
		"edit adds":              {"Edit", map[string]any{"file_path": at("a.py"), "old_string": "k = ''", "new_string": "k = '" + tok + "'"}, true},
		"edit removes":           {"Edit", map[string]any{"file_path": at("a.py"), "old_string": "k = '" + tok + "'", "new_string": "k = ''"}, false},
		"edit next to":           {"Edit", map[string]any{"file_path": at("a.py"), "old_string": "k = '" + tok + "'", "new_string": "key = '" + tok + "'"}, false},
		"edit replaces":          {"Edit", map[string]any{"file_path": at("a.py"), "old_string": "k = '" + tok + "'", "new_string": "k = '" + other + "'"}, true},
		"list of edits":          {"MultiEdit", map[string]any{"file_path": at("a.py"), "edits": []any{map[string]any{"old_string": "a", "new_string": "k = '" + tok + "'"}}}, true},
		"notebook":               {"NotebookEdit", map[string]any{"notebook_path": at("a.ipynb"), "new_source": "k = '" + tok + "'"}, true},
		"command":                {"Bash", map[string]any{"command": "echo " + tok + " > a.txt"}, true},
		"file git ignores":       {"Write", map[string]any{"file_path": at(".env"), "content": "K=" + tok + "\n"}, false},
		"new folder git ignores": {"Write", map[string]any{"file_path": at("secrets/x/a"), "content": "K=" + tok + "\n"}, false},
		"allowed path":           {"Write", map[string]any{"file_path": at("docs/a.md"), "content": "K=" + tok + "\n"}, false},
		"test file, low":         {"Write", map[string]any{"file_path": at("a_test.go"), "content": "password := \"" + td.Rand(402, 24, td.Alnum) + "\"\n"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			code, reason, errs := callTool(t, dir, c.tool, c.input)
			if code != exitClean || errs != "" || (reason != "") != c.deny {
				t.Errorf("exit %d, reason %q, stderr %q", code, reason, errs)
			}
			if strings.Contains(reason, tok) || strings.Contains(reason, other) || strings.Contains(reason, "hushhound:allow") {
				t.Errorf("the reason gives away the key, or how to get around the check: %q", reason)
			}
		})
	}
	// a tracked file is not ignored, whatever .gitignore says
	put(t, "", dir, "secrets", "tracked")
	gitIn(t, dir, "add", "-f", "secrets/tracked")
	if _, reason, _ := callTool(t, dir, "Write", map[string]any{"file_path": at("secrets/tracked"), "content": tok}); reason == "" {
		t.Error("wrote a key to a tracked file")
	}
}

func TestAgentHookOutsideARepository(t *testing.T) {
	dir := t.TempDir()
	if code, reason, errs := callTool(t, dir, "Write", map[string]any{"file_path": filepath.Join(dir, "a.py"), "content": tokenLine(403)}); code != exitClean || reason == "" {
		t.Errorf("exit %d, reason %q, stderr %q", code, reason, errs)
	}
}

// Exit code 2 blocks the call: one that could not be checked must not pass for a clean one.
func TestAgentHookFailsClosed(t *testing.T) {
	for _, in := range []string{"", "not json", "{}", `{"tool_input": "x"}`, `{"hook_event_name": "PostToolUse", "tool_input": {"content": "x"}}`} {
		pipeIn(t, strings.NewReader(in))
		if code, out, errs := runCLI("agent-hook"); code != exitError || out != "" || errs == "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", in, code, out, errs)
		}
	}
	dir := t.TempDir()
	put(t, `{"disabel": []}`, dir, ".hushhound.json")
	if code, _, errs := callTool(t, dir, "Write", map[string]any{"content": "x"}); code != exitError || errs == "" {
		t.Errorf("broken config: exit %d, stderr %q", code, errs)
	}
	if code, _, _ := callTool(t, dir, "Write", map[string]any{"content": "x"}, "--min-severity", "all"); code != exitError {
		t.Error("unknown severity")
	}
}
