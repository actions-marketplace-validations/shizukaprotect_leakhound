package fix

import (
	"strings"
	"testing"

	"github.com/shizukaprotect/hushhound/internal/rules"
)

func TestGuidesNameRulesThatExist(t *testing.T) {
	known := map[string]bool{"ml-secret": true}
	for _, r := range rules.Builtin() {
		known[r.ID] = true
	}
	for _, r := range rules.BuiltinPaths() {
		known[r.ID] = true
	}
	for id, g := range guides {
		if !known[id] {
			t.Errorf("a guide for %s, which is not a rule", id)
		}
		if g.how == "" || !strings.HasPrefix(g.url, "https://") || strings.ContainsAny(g.url, " ()") {
			t.Errorf("%s: %+v", id, g)
		}
	}
	for _, set := range []map[string]bool{chosen, keyPairs} {
		for id := range set {
			if !known[id] {
				t.Errorf("%s is not a rule", id)
			}
		}
	}
}

func TestWrap(t *testing.T) {
	got := strings.Join(wrap("aa bb cc\nhttps://a.very.long/address x", 6), "|")
	if got != "aa bb|cc|https://a.very.long/address|x" {
		t.Error(got)
	}
}
