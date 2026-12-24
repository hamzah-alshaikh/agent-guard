package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
)

// The commands for the person who sets the guard up: help, version, init and doctor.

const usage = `agent-guard keeps AI coding sessions inside the rules of your project.

Usage: agent-guard [--main=<branch>] <command>

Set up:
  init                write starter rules and the Claude Code hook; never overwrites a file
  doctor              check the setup and say how to fix it
  version             print the version
  help                print this text

Run by git, CI and Claude Code:
  ci                  judge the branch's changes against origin/<main>
  pre-commit          judge the staged changes
  commit-msg <file>   judge a commit message
  claude-hook <file>  judge one Claude Code tool call, given as JSON in the file

--main names the branch that holds the rules, if it is not called main.
Documentation: https://github.com/hamzah-alshaikh/agent-guard`

const (
	claudeSettingsFile = ".claude/settings.json"
	localSettingsFile  = ".claude/settings.local.json"
)

var (
	//go:embed examples/simple.yaml
	starterRules string
	//go:embed examples/claude-settings.json
	starterSettings string
)

// setup runs a command that judges nothing. found is false for every other command.
func setup(ctx context.Context, args []string, out io.Writer) (found bool, err error) {
	if len(args) != 1 {
		return false, nil
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, err = fmt.Fprintln(out, usage)
	case "version", "--version":
		_, err = fmt.Fprintln(out, "agent-guard", version())
	case "init":
		err = initProject(ctx, out)
	case "doctor":
		err = doctor(ctx, out)
	default:
		return false, nil
	}
	return true, err
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(unknown)"
}

func initProject(ctx context.Context, out io.Writer) error {
	_, dir, err := repository(ctx, ".")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, f := range []struct{ name, text string }{{configFile, starterRules}, {claudeSettingsFile, hookSettings()}} {
		switch err := create(root, f.name, f.text); {
		case errors.Is(err, fs.ErrExist):
			_, _ = fmt.Fprintf(out, "kept     %s (it exists; compare it with the README)\n", f.name)
		case err != nil:
			return err
		default:
			_, _ = fmt.Fprintf(out, "created  %s\n", f.name)
		}
	}
	_, err = fmt.Fprintf(out, "\nNext:\n  1. Adapt %s.\n  2. Commit both files on a branch and merge it into %s: the rules count only from there.\n"+
		"  3. Run \"agent-guard doctor\".\n", configFile, mainBranch.name)
	return err
}

func create(root *os.Root, name, text string) error {
	if err := root.MkdirAll(path.Dir(name), 0o750); err != nil {
		return err
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	return errors.Join(err, f.Close())
}

func hookSettings() string {
	if mainBranch.name == "main" {
		return starterSettings
	}
	return strings.Replace(starterSettings, " claude-hook ", " --main="+mainBranch.name+" claude-hook ", 1)
}

// ---- doctor

type report struct {
	out    io.Writer
	failed int
}

func (r *report) ok(format string, args ...any) {
	_, _ = fmt.Fprintf(r.out, "ok    "+format+"\n", args...)
}

func (r *report) fail(err error, fix string) {
	r.failed++
	_, _ = fmt.Fprintf(r.out, "FAIL  %v\n      fix: %s\n", err, fix)
}

func doctor(ctx context.Context, out io.Writer) error {
	_, root, err := repository(ctx, ".")
	if err != nil {
		return err
	}
	r := &report{out: out}
	r.rules(ctx, root)
	r.localRules(root)
	r.hook(root)
	r.program()
	_, _ = fmt.Fprintf(out, "\nNot checked: whether GitHub requires the guard's check and your review before a merge into %s.\n", mainBranch.name)
	if r.failed > 0 {
		return fmt.Errorf("%d problem(s) found", r.failed)
	}
	return nil
}

func (r *report) rules(ctx context.Context, root string) {
	if _, err := git(ctx, "-C", root, "rev-parse", "--verify", "--quiet", mainBranch.ref); err != nil {
		r.fail(errors.New("origin/"+mainBranch.name+" does not exist here"), `run "git fetch origin", or name your main branch with --main=<branch>`)
		return
	}
	p, err := readPolicy(ctx, root)
	if err != nil {
		r.fail(err, "merge a valid "+configFile+" into "+mainBranch.name+`, then run "git fetch origin"`)
		return
	}
	r.ok("rules on origin/%s", mainBranch.name)
	branch, err := git(ctx, "-C", root, "branch", "--show-current")
	branch = strings.TrimSpace(branch)
	if err != nil || branch == "" || branch == mainBranch.name {
		r.ok("no working branch is checked out, so nothing may change here")
		return
	}
	rule := p.rule(branch)
	if rule == nil {
		r.fail(fmt.Errorf("no rule fits the branch %q", branch), "rename the branch, or add a rule for it")
		return
	}
	r.ok("branch %q follows the rule %q (owner: %t); it may change %s", branch, rule.Match, rule.Owner, strings.Join(rule.Paths, ", "))
}

// localRules finds mistakes in a changed copy before it is merged. A missing copy is rules' business.
func (r *report) localRules(root string) {
	text, err := readFile(filepath.Join(root, configFile))
	if err != nil {
		return
	}
	if _, err := parsePolicy([]byte(text)); err != nil {
		r.fail(fmt.Errorf("the copy in this folder: %w", err), "correct it before you merge it")
		return
	}
	r.ok("the copy of %s in this folder is valid", configFile)
}

func (r *report) hook(root string) {
	text, err := readFile(filepath.Join(root, filepath.FromSlash(claudeSettingsFile)))
	if err != nil {
		r.fail(errors.New("no readable "+claudeSettingsFile), `run "agent-guard init", which writes it`)
		return
	}
	if err := checkHook(text); err != nil {
		r.fail(fmt.Errorf("%s: %w", claudeSettingsFile, err), "copy the hook from examples/claude-settings.json in the guard's repository"+mainHint())
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		r.fail(err, "set your home folder")
		return
	}
	for _, name := range []string{filepath.Join(root, filepath.FromSlash(localSettingsFile)), filepath.Join(home, filepath.FromSlash(claudeSettingsFile))} {
		text, err := readFile(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		s, broken := parseSettings(text)
		if err != nil || broken != nil || switchesOff(s) {
			r.fail(errors.New(filepath.ToSlash(name)+" is broken or switches all hooks off"), "correct it")
			return
		}
	}
	r.ok("Claude Code hook")
}

func mainHint() string {
	if mainBranch.name == "main" {
		return ""
	}
	return " and put --main=" + mainBranch.name + " in front of claude-hook"
}

// parseSettings keeps plain maps: like Claude Code, they tell upper from lower case and keep the last of two equal keys.
func parseSettings(text string) (map[string]any, error) {
	var s map[string]any
	err := json.Unmarshal([]byte(text), &s)
	return s, err
}

func switchesOff(settings map[string]any) bool {
	v, found := settings["disableAllHooks"]
	return found && v != false
}

// hookGroups are the settings' PreToolUse entries.
func hookGroups(settings map[string]any) []any {
	hooks, _ := settings["hooks"].(map[string]any)
	groups, _ := hooks["PreToolUse"].([]any)
	return groups
}

// checkHook accepts only the released hook. Another command, a time limit or "async" could let calls through unseen.
func checkHook(text string) error {
	released, err := parseSettings(hookSettings())
	if err != nil {
		return err
	}
	s, err := parseSettings(text)
	if err != nil {
		return err
	}
	if switchesOff(s) {
		return errors.New("disableAllHooks switches the guard off")
	}
	want, _ := hookGroups(released)[0].(map[string]any)
	wantHooks, _ := want["hooks"].([]any)
	for _, g := range hookGroups(s) {
		group, _ := g.(map[string]any)
		hooks, _ := group["hooks"].([]any)
		all := group["matcher"] == nil || group["matcher"] == "" || group["matcher"] == "*" || group["matcher"] == want["matcher"]
		if all && slices.ContainsFunc(hooks, func(h any) bool { return reflect.DeepEqual(h, wantHooks[0]) }) {
			return nil
		}
	}
	return errors.New("no PreToolUse hook with the command, options and matcher of the released one, so calls may go through unseen")
}

// program: the hook calls the guard in ~/go/bin. Without it, Claude Code can do nothing at all.
func (r *report) program() {
	home, err := os.UserHomeDir()
	if err != nil {
		r.fail(err, "set your home folder")
		return
	}
	name := filepath.Join(home, "go", "bin", "agent-guard")
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if _, err := os.Stat(name); err != nil {
		r.fail(errors.New("the program is not in "+filepath.Dir(name)+", where the hook looks for it"), "install it there (see the README)")
		return
	}
	r.ok("program in %s", filepath.Dir(name))
}
