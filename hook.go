package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// hookInput is the part of Claude Code's PreToolUse JSON that the guard reads.
type hookInput struct {
	Cwd  string `json:"cwd"`
	Tool string `json:"tool_name"`
	In   struct {
		Command  string `json:"command"`
		File     string `json:"file_path"`
		Notebook string `json:"notebook_path"`
		Content  string `json:"content"`
		Source   string `json:"new_source"`
		edit
		Edits []edit `json:"edits"`
	} `json:"tool_input"`
}

type edit struct {
	Old string `json:"old_string"`
	New string `json:"new_string"`
}

type hookOutput struct {
	Specific struct {
		Event    string `json:"hookEventName"`
		Decision string `json:"permissionDecision"`
		Reason   string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

// hookTimeout is shorter than Claude Code's own limit, after which it would stop waiting for an answer.
const hookTimeout = 20 * time.Second

// claudeHook judges one tool call. Silence allows it; any error denies it. A crash or a missing binary is a non-zero
// exit, which "|| exit 2" in the hook command turns into a block.
//
// The input is a file, not stdin: with stdin, an antivirus on Windows held every call back for 26 seconds.
func claudeHook(ctx context.Context, file string, out io.Writer) int {
	ctx, cancel := context.WithTimeout(ctx, hookTimeout)
	defer cancel()
	answer := make(chan error, 1)
	go func() { answer <- judgeTool(ctx, file) }()
	var err error
	select {
	case err = <-answer:
	case <-ctx.Done():
		err = errors.New("the check took too long")
	}
	if err == nil {
		return 0
	}
	var o hookOutput
	o.Specific.Event, o.Specific.Decision, o.Specific.Reason = "PreToolUse", "deny", "agent-guard: "+err.Error()
	if err := json.NewEncoder(out).Encode(o); err != nil {
		return 2
	}
	return 0
}

func judgeTool(ctx context.Context, file string) error {
	text, err := readFile(file)
	if err != nil {
		return err
	}
	var h hookInput
	if err := json.Unmarshal([]byte(text), &h); err != nil {
		return fmt.Errorf("hook input: %w", err)
	}
	root, branch, err := project(ctx, h.Cwd)
	if err != nil {
		return err
	}
	p, err := readPolicy(ctx, root)
	if err != nil {
		return err
	}
	switch h.Tool {
	case "Bash", "PowerShell", "Monitor":
		if h.In.Command == "" {
			return errors.New("no command to check")
		}
		return newShellGuard(p, root, h.Cwd, branch).check(h.In.Command, h.Tool == "PowerShell")
	case "Edit", "Write", "MultiEdit", "NotebookEdit":
		return h.judgeEdit(ctx, p, root, branch)
	}
	if strings.HasPrefix(h.Tool, "mcp__") {
		if connectorWrites.MatchString(h.Tool) {
			return errors.New("changes go through a local branch and a pull request, which only the owner merges")
		}
		return nil
	}
	return fmt.Errorf("unknown tool %q", h.Tool)
}

// connectorWrites are the tools of GitHub and GitLab connectors that change branches without git.
var connectorWrites = regexp.MustCompile(`(?i)merge_(pull|merge)_?request|push_files|create_or_update_file|delete_file|accept_merge`)

// project finds the session's repository. The session may have moved since it started: to a worktree of the same
// repository, which then counts, or to any other folder, which does not.
func project(ctx context.Context, cwd string) (root, branch string, err error) {
	dir := os.Getenv("CLAUDE_PROJECT_DIR")
	if dir == "" {
		dir = "."
	}
	shared, root, err := repository(ctx, dir)
	if err != nil {
		return "", "", err
	}
	if cwd != "" {
		if s, r, err := repository(ctx, cwd); err == nil && s == shared {
			root = r
		}
	}
	branch, err = git(ctx, "-C", root, "branch", "--show-current")
	return root, strings.TrimSpace(branch), err
}

// repository returns the .git folder that all worktrees share, and the root of this one.
func repository(ctx context.Context, dir string) (shared, root string, err error) {
	out, err := git(ctx, "-C", dir, "rev-parse", "--path-format=absolute", "--git-common-dir", "--show-toplevel")
	if err != nil {
		return "", "", err
	}
	shared, root, _ = strings.Cut(strings.TrimSpace(out), "\n")
	return shared, root, nil
}

func (h hookInput) judgeEdit(ctx context.Context, p policy, root, branch string) error {
	file := h.In.File + h.In.Notebook // a call has only one of them
	if file == "" {
		return errors.New("no file to check")
	}
	n := newNames(p, root, p.isOwner(branch))
	if strings.HasPrefix(strings.ReplaceAll(file, `\`, "/"), "//") {
		return errors.New("network and device paths hide which file changes")
	}
	if err := n.check([]string{slashed(h.Cwd)}, file); err != nil {
		return err
	}
	file, inside := relative(root, h.Cwd, file)
	if gitFile.MatchString(slashed(file)) {
		return errProtectedPath
	}
	if !inside {
		return nil // the scratch folder, Claude's own notes; protected paths of other clones were refused above
	}
	c := change{Path: file, Status: 'M', Added: numbered(h.In.Content + h.In.Source)}
	for _, e := range append(h.In.Edits, h.In.edit) {
		removed, added := changedLines(e)
		c.Removed, c.Added = append(c.Removed, removed...), append(c.Added, added...)
	}
	return refusal(check(p, branch, []change{c}), func() bool { return ignored(ctx, root, file) })
}

// refusal joins the violations. An ignored file may lie outside the branch's paths: build output and notes never reach a
// commit, and "git add -f" is judged there.
func refusal(found []violation, ignored func() bool) error {
	var why []string
	for _, v := range found {
		if v.Rule != "path-ownership" || !ignored() {
			why = append(why, v.String())
		}
	}
	if len(why) > 0 {
		return errors.New(strings.Join(why[:min(len(why), 10)], "; "))
	}
	return nil
}

// ignored: git leaves the file out of commits. A tracked file never counts, whatever .gitignore says, nor does a file of
// another repository or worktree, nor a name that Windows opens as another file.
func ignored(ctx context.Context, root, file string) bool {
	if !cleanPath(file) || inOtherRepository(root, file) {
		return false
	}
	if _, err := git(ctx, "-C", root, "check-ignore", "-q", "--", "./"+file); err != nil {
		return false
	}
	tracked, err := git(ctx, "-C", root, "ls-files", "--", ":(top,icase,literal)"+file) // A.go is a.go on Windows and macOS
	return err == nil && tracked == ""
}

func inOtherRepository(root, file string) bool {
	for dir := path.Dir(file); dir != "."; dir = path.Dir(dir) {
		if _, err := os.Lstat(path.Join(root, dir, ".git")); err == nil {
			return true
		}
	}
	return false
}

// relative returns the path inside the repository, in its own upper and lower case.
func relative(root, cwd, file string) (string, bool) {
	file = strings.ReplaceAll(file, `\`, "/")
	if !absolute.MatchString(strings.ToLower(file)) {
		file = strings.ReplaceAll(cwd, `\`, "/") + "/" + file
	}
	if m := unixDrive.FindString(strings.ToLower(file)); m != "" {
		file = m[1:2] + ":/" + file[len(m):]
	}
	file = path.Clean(file)
	if len(file) <= len(root) || !strings.EqualFold(file[:len(root)+1], root+"/") {
		return "", false
	}
	return file[len(root)+1:], true
}

func numbered(text string) []line {
	var out []line
	for l := range strings.Lines(text) {
		out = append(out, line{len(out) + 1, strings.TrimRight(l, "\r\n")})
	}
	return out
}

// changedLines leaves out the lines an edit only repeats to find its place. Their numbers in the file are unknown.
func changedLines(e edit) (removed, added []line) {
	removed, added = numbered(e.Old), numbered(e.New)
	same := func(a, b line) bool { return a.Text == b.Text }
	for len(removed) > 0 && len(added) > 0 && same(removed[0], added[0]) {
		removed, added = removed[1:], added[1:]
	}
	for len(removed) > 0 && len(added) > 0 && same(removed[len(removed)-1], added[len(added)-1]) {
		removed, added = removed[:len(removed)-1], added[:len(added)-1]
	}
	for _, l := range [][]line{removed, added} {
		for i := range l {
			l[i].No = 0
		}
	}
	return slices.Clip(removed), slices.Clip(added)
}
