package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// git runs git without a shell. Callers pass fixed arguments or a checked commit hash, never
// other text from a diff, a branch name or stdin.
func git(ctx context.Context, args ...string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "git", "--no-replace-objects") // a local `git replace` could swap HEAD
	cmd.Args = append(cmd.Args, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}

// diff returns the changed files between the two sides that rev names ("origin/main...HEAD", or "--cached HEAD").
func diff(ctx context.Context, rev ...string) ([]change, error) {
	names, err := git(ctx, append([]string{"diff", "--no-renames", "--no-relative", "--ignore-submodules=none",
		"--name-status", "-z"}, rev...)...)
	if err != nil {
		return nil, err
	}
	// --text: a .gitattributes in the branch cannot hide a file's content by calling it binary.
	patch, err := git(ctx, append([]string{"diff", "--no-renames", "--no-relative", "--ignore-submodules=none", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
		"--submodule=short", "-U0"}, rev...)...)
	if err != nil {
		return nil, err
	}
	changes, err := parsePatch(patch)
	if err != nil {
		return nil, err
	}
	// Both outputs list the files in the same order, so names never have to be parsed out of the patch.
	fields := strings.Split(strings.TrimSuffix(names, "\x00"), "\x00")
	if names == "" {
		fields = nil
	}
	if len(fields) != 2*len(changes) {
		return nil, errors.New("git's file list and patch disagree (a file that became a symlink?)")
	}
	for i := range changes {
		changes[i].Status, changes[i].Path = fields[2*i][0], fields[2*i+1]
	}
	return changes, nil
}

// linkMode finds symlinks (120000) and submodules (160000) in a file's header lines.
var linkMode = regexp.MustCompile(`^(?:new file mode|new mode|index [0-9a-f]+\.\.[0-9a-f]+) 1[26]0000$`)

var hunk = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// patchReader walks a patch. Hunk lengths, not line prefixes, decide what is content and what is a header.
type patchReader struct {
	files            []change
	oldNo, newNo     int
	oldLeft, newLeft int // lines still to come in the current hunk
}

// parsePatch reads the added and removed lines of each file. Anything unexpected is an error, never skipped.
func parsePatch(patch string) ([]change, error) {
	var r patchReader
	for l := range strings.Lines(patch) {
		if err := r.read(strings.TrimSuffix(l, "\n")); err != nil {
			return nil, err
		}
	}
	if r.oldLeft > 0 || r.newLeft > 0 {
		return nil, errors.New("patch ends inside a hunk")
	}
	return r.files, nil
}

func (r *patchReader) read(l string) (err error) {
	switch {
	case strings.HasPrefix(l, `\ `): // "\ No newline at end of file"
	case r.oldLeft > 0 || r.newLeft > 0:
		return r.content(l)
	case strings.HasPrefix(l, "diff --git "):
		r.files = append(r.files, change{})
	case len(r.files) == 0:
		return errors.New("patch does not start with a file header")
	case strings.HasPrefix(l, "@@"):
		r.oldNo, r.oldLeft, r.newNo, r.newLeft, err = parseHunk(l)
	default:
		c := &r.files[len(r.files)-1]
		c.Link = c.Link || linkMode.MatchString(l)
		c.Mode = c.Mode || strings.HasPrefix(l, "new mode ")
	}
	return err
}

func (r *patchReader) content(l string) error {
	c := &r.files[len(r.files)-1]
	switch {
	case r.oldLeft > 0 && strings.HasPrefix(l, "-"):
		c.Removed = append(c.Removed, line{r.oldNo, l[1:]})
		r.oldNo, r.oldLeft = r.oldNo+1, r.oldLeft-1
	case r.newLeft > 0 && strings.HasPrefix(l, "+"):
		c.Added = append(c.Added, line{r.newNo, l[1:]})
		r.newNo, r.newLeft = r.newNo+1, r.newLeft-1
	default:
		return errors.New("unexpected line inside a hunk")
	}
	return nil
}

func parseHunk(l string) (oldNo, oldLen, newNo, newLen int, err error) {
	m := hunk.FindStringSubmatch(l)
	if m == nil {
		return 0, 0, 0, 0, errors.New("unreadable hunk header")
	}
	n := [4]int{0, 1, 0, 1} // a missing length means 1
	for i, s := range m[1:] {
		if s == "" {
			continue
		}
		if n[i], err = strconv.Atoi(s); err != nil {
			return 0, 0, 0, 0, fmt.Errorf("hunk header: %w", err)
		}
	}
	return n[0], n[1], n[2], n[3], nil
}
