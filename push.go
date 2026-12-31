package main

import (
	"fmt"
	"io"
	"strings"
)

// maxPushInput bounds the list of refs git gives a pre-push hook.
const maxPushInput = 16 << 20

// pushedRevisions turns what git tells a pre-push hook into the commits the remote does not have
// yet. Each line of input is <local ref> <local object> <remote ref> <remote object>; remote is
// the remote's name, or its URL if it has none. known reports whether a commit is in the local
// repository. It returns nil if nothing new is pushed, as when a branch is deleted.
func pushedRevisions(input io.Reader, remote string, known func(string) bool) ([]string, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxPushInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPushInput {
		return nil, fmt.Errorf("the list of refs is larger than %s", sizeText(maxPushInput))
	}
	var local, there []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 || !isObjectID(f[1]) || !isObjectID(f[3]) {
			return nil, fmt.Errorf("standard input is not what git gives a pre-push hook: %q", line)
		}
		if !isZero(f[1]) && !seen[f[1]] {
			seen[f[1]] = true
			local = append(local, f[1])
		}
		if !isZero(f[3]) && !seen["-"+f[3]] && known(f[3]) {
			seen["-"+f[3]] = true
			there = append(there, f[3])
		}
	}
	if len(local) == 0 {
		return nil, nil
	}
	revs := append(local, "--not")
	revs = append(revs, there...)
	// the branches seen at the remote before. A URL or a pattern is not a remote's name.
	if remote != "" && !strings.ContainsAny(remote, `:*?[\`) {
		revs = append(revs, "--remotes="+remote)
	}
	return revs, nil
}

func isObjectID(s string) bool {
	return (len(s) == 40 || len(s) == 64) && strings.Trim(s, "0123456789abcdef") == ""
}

func isZero(id string) bool { return strings.Trim(id, "0") == "" }
