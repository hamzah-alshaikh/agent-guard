package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func useMain(t *testing.T, name string) {
	t.Helper()
	old := mainBranch
	mainBranch = newMainBranch(name)
	t.Cleanup(func() { mainBranch = old })
}

// begin runs the program as the command line does, and returns its exit code and both outputs together.
func begin(t *testing.T, args ...string) (int, string) {
	t.Helper()
	old := mainBranch
	defer func() { mainBranch = old }()
	var out bytes.Buffer
	return start(t.Context(), args, &out, &out), out.String()
}

func wantOutput(t *testing.T, code, wantCode int, out string, parts ...string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("code = %d, want %d: %s", code, wantCode, out)
	}
	for _, p := range parts {
		if !strings.Contains(out, p) {
			t.Fatalf("%q is missing in: %s", p, out)
		}
	}
}

// home is an empty home folder, with the guard installed if asked.
func home(t *testing.T, installed bool) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if installed {
		name := "agent-guard"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		write(t, filepath.Join(dir, "go", "bin", name), "x")
	}
	return dir
}

func TestStart_HelpAndVersion(t *testing.T) {
	code, out := begin(t, "help")
	wantOutput(t, code, 0, out, "init", "doctor", "pre-commit", "--main")
	code, out = begin(t, "version")
	wantOutput(t, code, 0, out, "agent-guard ")
	code, out = begin(t, "dance")
	wantOutput(t, code, 1, out, "agent-guard help")
	code, out = begin(t)
	wantOutput(t, code, 1, out, "agent-guard help")
}

func TestStart_RefusesABadMainBranch(t *testing.T) {
	for _, a := range []string{"--main", "--main=", "--main=-x", "--main=a b", "--main=a:b", "--mainx=a"} {
		if code, out := begin(t, a, "claude-hook", "x"); code != 1 {
			t.Errorf("%q: code = %d: %s", a, code, out)
		}
	}
}

func TestInitThenDoctor(t *testing.T) {
	for _, name := range []string{"main", "master"} {
		t.Run(name, func(t *testing.T) {
			repo(t)
			home(t, true)
			gitDo(t, "rm", "-q", configFile)
			option := "--main=" + name
			code, out := begin(t, option, "init")
			wantOutput(t, code, 0, out, "created  "+configFile, "created  "+claudeSettingsFile)
			commit(t)
			gitDo(t, "update-ref", "refs/remotes/origin/"+name, "HEAD")
			gitDo(t, "switch", "-q", "-c", "feature/x")
			code, out = begin(t, option, "doctor")
			wantOutput(t, code, 0, out, "rules on origin/"+name, `branch "feature/x"`, "ok    Claude Code hook", "Not checked")

			write(t, configFile, "mine")
			code, out = begin(t, option, "init")
			wantOutput(t, code, 0, out, "kept     "+configFile, "kept     "+claudeSettingsFile)
			if text, err := os.ReadFile(configFile); err != nil || string(text) != "mine" {
				t.Fatalf("init changed a file: %q, %v", text, err)
			}
		})
	}
}

func TestDoctor_FindsProblems(t *testing.T) {
	hookWith := func(old, replacement string) func(*testing.T) {
		return func(t *testing.T) {
			write(t, claudeSettingsFile, strings.Replace(starterSettings, old, replacement, 1))
		}
	}
	cases := []struct {
		name   string
		breaks func(t *testing.T)
		option string
		want   string
	}{
		{"another main branch", func(*testing.T) {}, "--main=master", "origin/master does not exist"},
		{"no rules on main", func(t *testing.T) {
			gitDo(t, "rm", "-q", configFile)
			commit(t)
			gitDo(t, "update-ref", "refs/remotes/origin/main", "HEAD")
		}, "", "no readable " + configFile},
		{"mistake in the new rules", func(t *testing.T) { write(t, configFile, "branchs: []\n") }, "", "the copy in this folder"},
		{"branch without a rule", func(t *testing.T) { gitDo(t, "switch", "-q", "-c", "nobody/x") }, "", `no rule fits the branch "nobody/x"`},
		{"no settings", func(t *testing.T) { gitDo(t, "rm", "-q", "-f", claudeSettingsFile) }, "", "no readable " + claudeSettingsFile},
		{"broken settings", hookWith("{", ""), "", claudeSettingsFile + ":"},
		{"no hook", hookWith("agent-guard", "other"), "", "no PreToolUse hook"},
		{"hook that fails open", hookWith(" || exit 2", ""), "", "no PreToolUse hook with"},
		{"hook that never blocks", hookWith("|| exit 2", "|| true # exit 2"), "", "no PreToolUse hook with"},
		{"wrong exit code", hookWith("exit 2", "exit 20"), "", "no PreToolUse hook with"},
		{"denial thrown away", hookWith("|| exit 2", ">/dev/null || exit 2"), "", "no PreToolUse hook with"},
		{"hook with other rules", hookWith(" claude-hook", " --main=evil claude-hook"), "", "no PreToolUse hook with"},
		{"hook in the background", hookWith(`"type": "command"`, `"type": "command", "async": true`), "", "no PreToolUse hook with"},
		{"matcher without a tool", hookWith("|PowerShell|", "|"), "", "no PreToolUse hook with"},
		{"matcher without connectors", hookWith("|mcp__", "|x__"), "", "no PreToolUse hook with"},
		{"broken matcher", hookWith("delete_file).*", "delete_file).*|("), "", "no PreToolUse hook with"},
		{"key in another case", hookWith("\"hooks\"", "\"Hooks\""), "", "no PreToolUse hook with"},
		{"second, empty key", func(t *testing.T) {
			write(t, claudeSettingsFile, strings.TrimSuffix(strings.TrimSpace(starterSettings), "}")+`, "hooks": {}}`)
		}, "", "no PreToolUse hook with"},
		{"hooks off for the user", func(t *testing.T) {
			write(t, filepath.Join(home(t, true), claudeSettingsFile), `{"disableAllHooks": true}`)
		}, "", "switches all hooks off"},
		{"hooks off", hookWith("{", `{"disableAllHooks": true,`), "", "disableAllHooks"},
		{"hooks off for this person", func(t *testing.T) { write(t, localSettingsFile, `{"disableAllHooks": true}`) }, "", localSettingsFile},
		{"program missing", func(t *testing.T) { home(t, false) }, "", "the program is not in"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo(t)
			home(t, true)
			write(t, claudeSettingsFile, starterSettings)
			commit(t)
			c.breaks(t)
			args := []string{"doctor"}
			if c.option != "" {
				args = []string{c.option, "doctor"}
			}
			code, out := begin(t, args...)
			wantOutput(t, code, 1, out, "FAIL  ", c.want, "problem(s) found")
		})
	}
}

func TestDoctor_HookNamesTheMainBranch(t *testing.T) {
	repo(t)
	home(t, true)
	gitDo(t, "update-ref", "refs/remotes/origin/master", "HEAD")
	write(t, claudeSettingsFile, starterSettings)
	code, out := begin(t, "--main=master", "doctor")
	wantOutput(t, code, 1, out, "no PreToolUse hook with", "put --main=master")
}

func TestSetup_OutsideARepository(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
	t.Chdir(dir)
	for _, c := range []string{"init", "doctor"} {
		if code, out := begin(t, c); code != 1 {
			t.Errorf("%s: code = %d: %s", c, code, out)
		}
	}
}

// With --main=master, the same rules hold for master.
func TestOtherMainBranch(t *testing.T) {
	useMain(t, "master")
	for _, c := range []string{
		`git push origin master`,
		`git push origin HEAD:master`,
		`git push origin HEAD:refs/heads/master`,
		`git switch master && git push`,
		`git fetch . HEAD:refs/remotes/origin/master`,
		`git symbolic-ref refs/remotes/origin/master refs/heads/x`,
	} {
		if judge(t, c, false) == nil {
			t.Errorf("allowed: %s", c)
		}
	}
	for _, c := range []string{`git push`, `git fetch origin master`, `git merge origin/master`, `git switch -c a/b origin/master && git push -u origin a/b`} {
		if err := judge(t, c, false); err != nil {
			t.Errorf("denied (%v): %s", err, c)
		}
	}
	p := loadPolicy(t)
	if p.rule("master") != nil {
		t.Error("master has a rule")
	}
}

func TestStart_JudgesAgainstTheNamedBranch(t *testing.T) {
	repo(t)
	gitDo(t, "update-ref", "refs/remotes/origin/master", "HEAD")
	gitDo(t, "update-ref", "-d", "refs/remotes/origin/main")
	gitDo(t, "switch", "-q", "-c", "platform/x")
	write(t, "libs/a.go", "package a\n")
	commit(t)
	code, out := begin(t, "--main=master", "ci")
	wantOutput(t, code, 0, out)
	code, out = begin(t, "ci")
	wantOutput(t, code, 1, out, "origin/main")
	code, out = begin(t, "--main=master", "claude-hook", input(t, `{"tool_name":"Bash","tool_input":{"command":"git push origin master"}}`))
	wantOutput(t, code, 0, out, `"deny"`)
}

// A file git ignores never reaches a commit, so any branch may write it. Everything else about it still counts.
func TestHook_IgnoredFiles(t *testing.T) {
	repo(t)
	t.Setenv("CLAUDE_PROJECT_DIR", "")
	write(t, ".gitignore", "bin/\nlibs/go/price/\n.claude/\nwt/\ndocs::*\n.git::*\n")
	write(t, "wt/a/.git", "gitdir: elsewhere\n")
	gitDo(t, "symbolic-ref", "HEAD", "refs/heads/team/orders/SHOP-2401")
	for _, c := range []struct{ name, file, content, want string }{
		{"ignored", "bin/notes.md", "x", ""},
		{"not ignored", "notes.md", "x", "path-ownership"},
		{"tracked, although a line ignores its folder", "libs/go/price/a_test.go", "x", "path-ownership"},
		{"tracked, in another case", "libs/go/price/A_test.go", "x", "path-ownership"},
		{"another worktree", "wt/a/x.go", "x", "path-ownership"},
		{"second name of a folder", "docs::$INDEX_ALLOCATION/rules/x.md", "x", "protected"},
		{"second name of git's folder", ".git::$INDEX_ALLOCATION/refs/remotes/origin/main", "x", "protected"},
		{"second name of the hooks folder", ".git:$I30:$INDEX_ALLOCATION/hooks/pre-commit", "x", "protected"},
		{"name that Windows shortens", "bin/x.", "x", "path-ownership"},
		{"protected", ".claude/settings.local.json", "x", "protected"},
		{"secret", "bin/a.txt", fakeRandom, "[secret]"},
		{"looks like an option", "bin/--x", "x", ""},
	} {
		got := hook(t, "Write", call{"file_path": c.file, "content": c.content})
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: reason = %q, want %q", c.name, got, c.want)
		}
	}
	gitDo(t, "symbolic-ref", "HEAD", "refs/heads/main")
	if got := hook(t, "Write", call{"file_path": "bin/notes.md", "content": "x"}); got == "" {
		t.Error("a file was written on main")
	}
}
