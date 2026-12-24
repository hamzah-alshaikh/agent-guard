// Command agent-guard enforces a project's rules (.agent-guard.yaml on its main branch) on a diff, a commit
// message or one tool call of an AI coding session. README.md explains the rules.
//
//	agent-guard ci                 # the branch's diff against the main branch
//	agent-guard pre-commit         # the staged changes
//	agent-guard commit-msg <file>  # the commit message
//	agent-guard claude-hook <file> # one Claude Code tool call, as JSON in the file; denies with JSON on stdout
//
// setup.go has the commands for people: init, doctor, version and help.
//
// ci judges the branch's net diff: a secret added in one commit and removed in a later one is left to gitleaks, which
// scans every commit.
//
// It exits 0 when everything is allowed and 1 otherwise; any error counts as "not allowed".
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const timeout = 2 * time.Minute

// mainBranch is the branch that holds the rules. Only --main changes it, in the reviewed hook, git hook and CI commands.
var mainBranch = newMainBranch("main")

type reviewedBranch struct {
	name  string
	ref   string         // the full name: a tag or local branch called "origin/main" would win over the short one and empty the diff
	named *regexp.Regexp // the branch to go to, create, rename or push to
	moved *regexp.Regexp // a place git would write that could move ref
}

func newMainBranch(name string) reviewedBranch {
	ref := "refs/remotes/origin/" + name
	return reviewedBranch{
		name:  name,
		ref:   ref,
		named: regexp.MustCompile(`(?i)^(-[bcm])?(refs/)?(heads/)?` + regexp.QuoteMeta(name) + `$`),
		moved: regexp.MustCompile(`(?i):.*remotes/|^--(ref|st)|^` + regexp.QuoteMeta(ref) + `$`),
	}
}

var branchName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)

// options reads --main, which stands in front of the command.
func options(args []string) ([]string, error) {
	if len(args) == 0 || !strings.HasPrefix(args[0], "--main") {
		return args, nil
	}
	name, found := strings.CutPrefix(args[0], "--main=")
	if !found || !branchName.MatchString(name) {
		return nil, errors.New("write the main branch as --main=<branch>")
	}
	mainBranch = newMainBranch(name)
	return args[1:], nil
}

var commitHash = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	code := start(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	stop()
	os.Exit(code)
}

func start(ctx context.Context, args []string, out, problems io.Writer) int {
	args, err := options(args)
	if err != nil {
		_, _ = fmt.Fprintln(problems, "agent-guard:", err)
		return 1
	}
	if len(args) == 2 && args[0] == "claude-hook" {
		return claudeHook(ctx, args[1], out)
	}
	found, err := setup(ctx, args, out)
	if err != nil {
		_, _ = fmt.Fprintln(problems, "agent-guard:", err)
		return 1
	}
	if found {
		return 0
	}
	return run(ctx, args, problems)
}

func run(ctx context.Context, args []string, out io.Writer) int {
	violations, err := dispatch(ctx, args)
	onGitHub := len(args) == 1 && args[0] == "ci" && os.Getenv("GITHUB_ACTIONS") == "true"
	for _, v := range violations {
		_, _ = fmt.Fprintln(out, "agent-guard:", v) // never starts with "::", a CI workflow command
		if onGitHub {
			_, _ = fmt.Fprintln(out, v.annotation())
		}
	}
	if err != nil {
		_, _ = fmt.Fprintln(out, "agent-guard:", err)
	}
	if err != nil || len(violations) > 0 {
		return 1
	}
	return 0
}

func dispatch(ctx context.Context, args []string) ([]violation, error) {
	switch {
	case len(args) == 1 && args[0] == "ci":
		return checkDiff(ctx, mainBranch.ref+"...HEAD")
	case len(args) >= 1 && args[0] == "pre-commit": // the index decides: lefthook's file list leaves deletions out
		return checkDiff(ctx, "--cached", commitBase(ctx))
	case len(args) == 2 && args[0] == "commit-msg":
		return nil, checkMessageFile(ctx, args[1])
	}
	return nil, errors.New("unknown command; \"agent-guard help\" lists them")
}

// commitBase is HEAD, or main's commit while main is being merged in: then only this branch's own changes count.
// Merging anything that is not already on main is judged like any other change.
func commitBase(ctx context.Context) string {
	head := mergeHead(ctx)
	if !commitHash.MatchString(head) {
		return "HEAD" // no merge, or more than one commit merged at once
	}
	if _, err := git(ctx, "merge-base", "--is-ancestor", head, mainBranch.ref); err != nil {
		return "HEAD"
	}
	return head
}

// mergeHead is the content of git's own MERGE_HEAD file ("" = no merge), never a tag or branch with that name.
func mergeHead(ctx context.Context) string {
	name, err := git(ctx, "rev-parse", "--git-path", "MERGE_HEAD")
	if err != nil {
		return ""
	}
	text, err := readFile(strings.TrimSuffix(name, "\n"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(text)
}

func checkDiff(ctx context.Context, rev ...string) ([]violation, error) {
	p, err := readPolicy(ctx, ".")
	if err != nil {
		return nil, err
	}
	changes, err := diff(ctx, rev...)
	if err != nil {
		return nil, err
	}
	branch, err := git(ctx, "branch", "--show-current") // empty on a detached HEAD, which no rule allows
	if err != nil {
		return nil, err
	}
	return check(p, strings.TrimSpace(branch), changes), nil
}

func checkMessageFile(ctx context.Context, name string) error {
	msg, err := readFile(name)
	if err != nil {
		return err
	}
	p, err := readPolicy(ctx, ".")
	if err != nil {
		return err
	}
	return checkMessage(p, msg, mergeHead(ctx) != "")
}

func readFile(name string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(filepath.Base(name))
	return string(b), err
}
