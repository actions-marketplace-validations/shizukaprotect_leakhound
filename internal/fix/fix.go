package fix

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/shizukaprotect/hushhound/internal/report"
	"github.com/shizukaprotect/hushhound/internal/rules"
	"github.com/shizukaprotect/hushhound/internal/scan"
)

// Leak is one secret with every place it was found in.
type Leak struct {
	scan.Finding
	Now    []scan.Place // in the files as they are
	Past   []scan.Place // in the history, each file at the oldest commit that added it
	Pushed bool         // one of those commits is on a remote branch
}

// Group puts findings of the same secret together, the most urgent first: live keys, then pushed
// ones, then by severity. Findings with a commit come from the history, the others from the files.
// pushed says whether a commit is on a remote branch.
func Group(findings []scan.Finding, pushed func(commit string) bool) []Leak {
	index := map[string]int{}
	var leaks []Leak
	for _, f := range findings {
		i, known := index[f.Same()]
		if !known {
			i = len(leaks)
			index[f.Same()] = i
			leaks = append(leaks, Leak{Finding: f})
		}
		l := &leaks[i]
		if f.Severity.Rank() > l.Severity.Rank() {
			l.Severity, l.InTest = f.Severity, f.InTest
		}
		if l.Verification == "" {
			l.Verification, l.VerifiedBy, l.Access = f.Verification, f.VerifiedBy, f.Access
		}
		if f.Commit == "" {
			lines := f.Lines
			if len(lines) == 0 {
				lines = []int{f.Line}
			}
			for _, n := range lines {
				l.Now = append(l.Now, scan.Place{File: f.File, Line: n})
			}
			continue
		}
		l.Commit, l.Author, l.Date = f.Commit, f.Author, f.Date
		l.Past = append(l.Past, scan.Place{File: f.File, Line: f.Line, Commit: f.Commit})
		l.Past = append(l.Past, f.AlsoIn...)
	}
	checked := map[string]bool{}
	for i := range leaks {
		for _, p := range leaks[i].Past {
			known, ok := checked[p.Commit]
			if !ok {
				known = pushed(p.Commit)
				checked[p.Commit] = known
			}
			if known {
				leaks[i].Pushed = true
				break
			}
		}
	}
	urgency := func(l Leak) int {
		n := l.Severity.Rank()
		if l.Pushed {
			n += 10
		}
		if l.Verification == "live" {
			n += 100
		}
		return n
	}
	sort.SliceStable(leaks, func(a, b int) bool { return urgency(leaks[a]) > urgency(leaks[b]) })
	return leaks
}

// steps is what to do about a leak, in order.
func steps(l Leak) []string {
	var out []string
	g, known := guides[l.RuleID]
	switch {
	case l.Verification == "rejected":
		out = append(out, l.VerifiedBy+" refuses this key. Make sure that it was revoked, and is not merely valid on another server.")
	case known:
		out = append(out, "Revoke it: "+g.how+".\n"+g.url)
	case keyPairs[l.RuleID]:
		out = append(out, "Make a new key pair, and remove the old public key everywhere it is trusted (authorized_keys, accounts, servers). If there is a certificate for it, have that revoked.")
	case l.Secret == "":
		out = append(out, "Open the file and change every password and key in it, at the service each belongs to.")
	case chosen[l.RuleID]:
		out = append(out, "Find out what it gives access to, and change it there.")
	default:
		out = append(out, "Revoke it at the provider.")
	}
	if l.Secret != "" && l.Verification != "rejected" {
		out = append(out, "Put the new one in an environment variable or a secret manager, not in a file git tracks.")
	}
	if len(l.Now) > 0 {
		if l.Secret == "" {
			out = append(out, "Take the file out of git and ignore it: git rm --cached, then add it to .gitignore.")
		} else {
			out = append(out, "Remove it from "+places(l.Now)+".")
		}
	}
	switch {
	case len(l.Past) == 0:
	case l.Pushed:
		out = append(out, "It stays in the history, where anyone with access to the repository can read it. Once it is revoked, that does no harm, so rewriting the history is optional, and it affects everyone with a clone.\n"+rewriteHistory)
	default:
		out = append(out, "Change the commit before you push: git commit --amend for the last one, git rebase -i for an older one.")
	}
	return out
}

// Text writes the plan for a terminal.
func Text(w io.Writer, leaks []Leak, color bool) error {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	if len(leaks) == 0 {
		_, err := fmt.Fprintln(w, paint("1;32", "No secrets found, nothing to fix."))
		return err
	}
	for i, l := range leaks {
		mark := map[rules.Severity]string{rules.High: "1;31", rules.Medium: "1;33", rules.Low: "1;36"}[l.Severity]
		fmt.Fprintf(w, "%s %s\n", paint(mark, fmt.Sprintf("%d.", i+1)), paint("1", title(l)))
		for _, f := range facts(l) {
			fmt.Fprintf(w, "   %-9s %s\n", f[0]+":", f[1])
		}
		fmt.Fprintln(w)
		for n, s := range steps(l) {
			for j, line := range wrap(s, 92) {
				if j == 0 {
					fmt.Fprintf(w, "   [%d] %s\n", n+1, line)
				} else {
					fmt.Fprintf(w, "       %s\n", line)
				}
			}
		}
		fmt.Fprintln(w)
	}
	_, err := fmt.Fprintln(w, summary(leaks))
	return err
}

// Markdown writes the plan as a checklist, for an issue.
func Markdown(w io.Writer, leaks []Leak) error {
	if len(leaks) == 0 {
		_, err := fmt.Fprintln(w, "### hushhound: nothing to fix")
		return err
	}
	fmt.Fprintf(w, "### hushhound: %d leaked secret(s)\n", len(leaks))
	for i, l := range leaks {
		fmt.Fprintf(w, "\n#### %d. %s\n\n", i+1, report.MarkdownText(title(l)))
		for _, f := range facts(l) {
			fmt.Fprintf(w, "- %s: %s\n", f[0], report.MarkdownText(f[1]))
		}
		fmt.Fprintln(w)
		for _, s := range steps(l) {
			text, link, _ := strings.Cut(s, "\n")
			fmt.Fprintf(w, "- [ ] %s", report.MarkdownText(text))
			if link != "" {
				fmt.Fprintf(w, " ([instructions](%s))", link) // from this package, never from the repository
			}
			fmt.Fprintln(w)
		}
	}
	_, err := fmt.Fprintf(w, "\n%s\n", summary(leaks))
	return err
}

func title(l Leak) string {
	t := report.Clean(l.Description)
	if l.Secret != "" {
		t += ": " + report.Clean(l.Secret)
	}
	if l.InTest {
		t += " (in a test file)"
	}
	return t
}

// facts are what is known about a leak, as pairs of label and text.
func facts(l Leak) (out [][2]string) {
	if v := report.Verification(l.Finding); v != "" {
		out = append(out, [2]string{"status", v})
	}
	if len(l.Now) > 0 {
		out = append(out, [2]string{"in files", places(l.Now)})
	}
	if len(l.Past) > 0 {
		day, _, _ := strings.Cut(l.Date, "T")
		out = append(out, [2]string{"leaked", fmt.Sprintf("commit %.7s by %s on %s, in %s", l.Commit, report.Clean(l.Author), report.Clean(day), places(l.Past))})
		if l.Pushed {
			out = append(out, [2]string{"pushed", "yes, treat it as known to others"})
		} else {
			out = append(out, [2]string{"pushed", "not on a remote branch this clone knows of"})
		}
	}
	return out
}

// places lists up to five files, each with its lines.
func places(ps []scan.Place) string {
	const most = 5
	var files []string
	at := map[string]int{}
	for _, p := range ps {
		i, ok := at[p.File]
		if !ok {
			i = len(files)
			at[p.File] = i
			files = append(files, report.Clean(p.File))
			if p.Line > 0 {
				files[i] += fmt.Sprintf(":%d", p.Line)
			}
		} else if p.Line > 0 && len(files[i]) < 200 {
			files[i] += fmt.Sprintf(",%d", p.Line)
		}
	}
	if n := len(files) - most; n > 0 {
		return strings.Join(files[:most], " ") + fmt.Sprintf(" and %d more file(s)", n)
	}
	return strings.Join(files, " ")
}

func summary(leaks []Leak) string {
	live, pushed := 0, 0
	for _, l := range leaks {
		if l.Verification == "live" {
			live++
		}
		if l.Pushed {
			pushed++
		}
	}
	s := fmt.Sprintf("%d leaked secret(s), %d pushed", len(leaks), pushed)
	if live > 0 {
		s += fmt.Sprintf(", %d live", live)
	}
	return s + ". This is a plan: nothing was changed or revoked."
}

// wrap breaks text into lines of at most width characters, and keeps the line ends it has.
func wrap(s string, width int) (out []string) {
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			if line != "" && len(line)+1+len(word) > width {
				out = append(out, line)
				line = ""
			}
			if line != "" {
				line += " "
			}
			line += word
		}
		out = append(out, line)
	}
	return out
}
