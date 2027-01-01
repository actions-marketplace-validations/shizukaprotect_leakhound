package scan

import (
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Some secrets take two lines: a string literal continued on the next one, and YAML, where a
// value may stand below its name. Each line is scanned by itself first; what is here looks at a
// line together with the one before it.

// pairFindings returns what only shows when text, line lineNo, is read together with prev, the
// line before it. prevFound and found are the findings on each. newPrev and newText say which of
// the two lines count: in a diff, a line that did not change is there only to complete the other.
// isYAML is yamlFile(file), worked out once per file.
func (s *Scanner) pairFindings(file string, lineNo int, prev, text string, inTest bool, prevFound, found []Finding, newPrev, newText, isYAML bool) []Finding {
	if len(prev) == 0 || len(text) == 0 {
		return nil
	}
	var out []Finding
	if line, implicit := continuation(prev, text); line != "" && (newPrev || newText) && !allowed(prev) && !allowed(text) {
		known := append(prevFound[:len(prevFound):len(prevFound)], found...)
		joined := s.joinedFindings(file, lineNo-1, line, text, inTest, known)
		if implicit {
			// two literals side by side may also be two values: only a format of its own counts
			joined = sureOnly(joined)
		}
		setNames(prev, joined)
		out = joined
	}
	if newText && isYAML {
		out = append(out, s.valueBelow(file, lineNo, prev, text, inTest, found)...)
	}
	return out
}

// continuation returns prev, ready to be joined with text, if a string literal at its end goes on
// at the start of text, or "". The ways to write that:
//
//	"abc" +       "abc" + \      "abc"         "abc" \       "abc"
//	    "def"         "def"          + "def"       "def"         "def"
//
// implicit is set for the last two, which have no operator.
func continuation(prev, text string) (line string, implicit bool) {
	p := strings.TrimRight(prev, " \t")
	if len(p) < 2 {
		return "", false
	}
	switch p[len(p)-1] {
	case '+', '.', '\\', '"', '\'':
	default:
		return "", false // nearly every line ends here
	}
	p = strings.TrimRight(strings.TrimSuffix(p, `\`), " \t")
	t := strings.TrimLeft(text, " \t")
	switch {
	case continued(p) && startsQuoted(t):
		return p, false
	case len(p) < 2 || len(t) < 2 || p[len(p)-1] != '"' && p[len(p)-1] != '\'':
		return "", false
	case (t[0] == '+' || t[0] == '.') && startsQuoted(t[1:]):
		return p, false
	case t[0] == p[len(p)-1]:
		return p + "+", true
	}
	return "", false
}

func yamlFile(file string) bool {
	base := strings.ToLower(path.Base(file))
	return strings.Contains(base, ".yml") || strings.Contains(base, ".yaml") // values.yaml.tpl too
}

var (
	// "password:", "password: |", "password: >-"
	openKey = regexp.MustCompile(`^[ \t]*(?:- +)*["']?([A-Za-z_][\w.\-]{0,63})["']?[ \t]*:[ \t]*(?:[|>][-+0-9]{0,2})?[ \t]*(?:#.*)?$`)
	// a Kubernetes or Docker variable: "- name: DB_PASSWORD" above "value: …"
	envName  = regexp.MustCompile(`^[ \t]*(?:- +)?(?:name|key):[ \t]*["']?([A-Za-z_][\w.\-]{0,63})["']?[ \t]*$`)
	envValue = regexp.MustCompile(`^[ \t]*value:[ \t]*(\S.*)$`)
)

// valueBelow scans a YAML value on the line below its name as if both were on one line.
func (s *Scanner) valueBelow(file string, lineNo int, prev, text string, inTest bool, found []Finding) []Finding {
	if len(prev) > 200 || len(text) > 4096 {
		return nil
	}
	// most lines of a YAML file are turned away before a regular expression sees them
	var name string
	at := len(text) - len(strings.TrimLeft(text, " \t")) // where the value starts
	value := strings.TrimRight(text[at:], " \t")
	if strings.HasPrefix(value, "value:") {
		m := envName.FindStringSubmatch(prev)
		if m == nil {
			return nil
		}
		v := envValue.FindStringSubmatchIndex(text)
		if v == nil {
			return nil
		}
		name, at = m[1], v[2]
	} else {
		// deeper than its name, and one word: not another key, a list or a script
		if len(value) < 4 || strings.HasSuffix(value, ":") || !startsQuoted(value) && strings.ContainsAny(value, " \t") ||
			at <= len(prev)-len(strings.TrimLeft(prev, " \t")) {
			return nil
		}
		m := openKey.FindStringSubmatch(prev)
		if m == nil {
			return nil
		}
		name = m[1]
	}
	if allowed(prev) || allowed(text) {
		return nil
	}
	lead := len(name) + 2
	known := newSpanSet(found)
	var out []Finding
	for _, f := range s.scanLine(file, lineNo, name+": "+text[at:], inTest) {
		if f.start < lead || f.RuleID == "private-key" || known.related(f.Secret, -1) {
			continue
		}
		f.start += at - lead
		f.Column = utf8.RuneCountInString(text[:f.start]) + 1
		out = append(out, f)
	}
	return out
}
