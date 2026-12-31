package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shizukaprotect/hushhound/internal/config"
	"github.com/shizukaprotect/hushhound/internal/report"
	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
)

// maxHookInput bounds what is read of a hook's input.
const maxHookInput = 64 << 20

// toolCall is what a coding agent sends a PreToolUse hook about a tool it is about to use.
type toolCall struct {
	Cwd       string          `json:"cwd"`
	Event     string          `json:"hook_event_name"`
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
}

// agentHook reads a tool call from standard input and refuses it if it would write a secret to a
// file. Whatever keeps it from checking is an error with exit code 2, which blocks the call too.
func agentHook(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent-hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "config file (default: "+config.FileName+" in the project)")
	minSeverity := fs.String("min-severity", "medium", "refuse only for findings at or above: low, medium or high")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: hushhound agent-hook [flags] < tool-call.json\n\nA PreToolUse hook for coding agents such as Claude Code: refuses to write secrets to files.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean
		}
		return exitError
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "hushhound agent-hook: not checked:", report.Clean(err.Error()))
		return exitError
	}
	if fs.NArg() > 0 {
		return fail(fmt.Errorf("takes no arguments, got %q", fs.Arg(0)))
	}
	least := rules.Severity(*minSeverity)
	if least != rules.Low && least != rules.Medium && least != rules.High {
		return fail(fmt.Errorf("unknown severity %q", *minSeverity))
	}

	data, err := io.ReadAll(io.LimitReader(stdin, maxHookInput+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > maxHookInput {
		return fail(fmt.Errorf("the tool call is larger than %s", sizeText(maxHookInput)))
	}
	var call toolCall
	if err := json.Unmarshal(data, &call); err != nil {
		return fail(fmt.Errorf("standard input is not a tool call in JSON: %w", err))
	}
	var input map[string]any
	if err := json.Unmarshal(call.ToolInput, &input); err != nil {
		return fail(errors.New("the tool call has no tool_input"))
	}
	if call.Event != "" && call.Event != "PreToolUse" {
		return fail(fmt.Errorf("this is a hook for PreToolUse, not %s", call.Event))
	}

	if call.Cwd == "" {
		call.Cwd = "."
	}
	root := scan.TopLevel(call.Cwd)
	if root == "" {
		root = call.Cwd
	}
	load, cfgPath := config.LoadRepo, filepath.Join(root, config.FileName)
	if *configPath != "" {
		load, cfgPath = config.Load, *configPath
		if _, err := os.Stat(cfgPath); err != nil {
			return fail(err)
		}
	}
	cfg, err := load(cfgPath)
	if err != nil {
		return fail(err)
	}
	sc, err := scan.New(cfg)
	if err != nil {
		return fail(err)
	}

	var oldText, newText []string
	collectText(input, "", &oldText, &newText)
	file := targetFile(input)
	display := call.ToolName
	if file != "" {
		if !filepath.IsAbs(file) {
			file = filepath.Join(call.Cwd, file)
		}
		display = filepath.ToSlash(relativeTo(root, file))
		// a file git ignores, such as .env, is where a secret belongs
		if cfg.AllowedPath(display) || scan.Ignored(root, file) {
			return exitClean
		}
	}
	before := strings.Join(oldText, "\n")
	seen := map[string]bool{}
	var found []scan.Finding
	for _, text := range newText {
		fs, err := sc.ScanReader(display, strings.NewReader(text))
		if err != nil {
			return fail(err)
		}
		for _, f := range fs {
			// text that was there before is not what this call adds
			if f.Severity.Rank() < least.Rank() || seen[f.Secret] || strings.Contains(before, f.Secret) {
				continue
			}
			seen[f.Secret] = true
			found = append(found, f)
		}
	}
	if len(found) == 0 {
		return exitClean
	}
	named := scan.NamedSecrets(found)
	scan.RedactAll(found, named)
	var why strings.Builder
	fmt.Fprintf(&why, "hushhound: this would write %d secret(s) to %s:\n", len(found), report.Clean(found[0].File))
	for i, f := range found {
		if i == 10 {
			fmt.Fprintf(&why, "- and %d more\n", len(found)-i)
			break
		}
		fmt.Fprintf(&why, "- %s: %s\n", report.Clean(f.Description), report.Clean(f.Secret))
	}
	why.WriteString("Read the value from an environment variable or a secret manager instead. If it is not a secret, ask the user how to go on.")
	type decision struct {
		Event    string `json:"hookEventName"`
		Decision string `json:"permissionDecision"`
		Reason   string `json:"permissionDecisionReason"`
	}
	if err := json.NewEncoder(stdout).Encode(map[string]decision{"hookSpecificOutput": {"PreToolUse", "deny", why.String()}}); err != nil {
		return fail(err)
	}
	return exitClean // the decision above counts only with exit code 0
}

// collectText gathers the strings in a tool's input. Tools name their fields as they like, so
// everything counts as new text except what a field called old_… says is replaced, and names of files.
func collectText(v any, field string, oldText, newText *[]string) {
	switch v := v.(type) {
	case string:
		switch {
		case strings.HasPrefix(field, "old_"):
			*oldText = append(*oldText, v)
		case !isPathField(field):
			*newText = append(*newText, v)
		}
	case []any:
		for _, e := range v {
			collectText(e, field, oldText, newText)
		}
	case map[string]any:
		names := make([]string, 0, len(v))
		for k := range v {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			collectText(v[k], k, oldText, newText)
		}
	}
}

func isPathField(name string) bool {
	return name == "file_path" || name == "notebook_path" || name == "path"
}

// targetFile is the file a tool is about to write, or "" if its input does not say.
func targetFile(input map[string]any) string {
	for _, k := range []string{"file_path", "notebook_path", "path"} {
		if s, ok := input[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// relativeTo is path relative to root, or path itself if it is not inside.
func relativeTo(root, path string) string {
	real := func(p string) string {
		if a, err := filepath.Abs(p); err == nil {
			p = a
		}
		for rest := ""; ; {
			if r, err := filepath.EvalSymlinks(p); err == nil {
				return filepath.Join(r, rest)
			}
			parent := filepath.Dir(p) // the file or its folder may not exist yet
			if parent == p {
				return filepath.Join(p, rest)
			}
			rest, p = filepath.Join(filepath.Base(p), rest), parent
		}
	}
	if rel, err := filepath.Rel(real(root), real(path)); err == nil && filepath.IsLocal(rel) {
		return rel
	}
	return path
}
