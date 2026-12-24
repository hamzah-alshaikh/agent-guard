package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type call map[string]any

func hook(t *testing.T, tool string, in call) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(call{"cwd": cwd, "tool_name": tool, "tool_input": in})
	if err != nil {
		t.Fatal(err)
	}
	return hookRaw(t, string(b))
}

func input(t *testing.T, text string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "input.json")
	write(t, name, text)
	return name
}

// hookRaw returns the reason of a denial, "" = allowed.
func hookRaw(t *testing.T, in string) string {
	t.Helper()
	var out bytes.Buffer
	if code := claudeHook(t.Context(), input(t, in), &out); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if out.Len() == 0 {
		return ""
	}
	var o hookOutput
	if err := json.Unmarshal(out.Bytes(), &o); err != nil {
		t.Fatal(err)
	}
	if o.Specific.Event != "PreToolUse" || o.Specific.Decision != "deny" || o.Specific.Reason == "" {
		t.Fatalf("not a denial Claude Code understands: %s", out.String())
	}
	return o.Specific.Reason
}

func TestHook(t *testing.T) {
	const own, team, rules = "services/orders/a.go", "team/orders/SHOP-2401", "admin/x"
	other := t.TempDir()
	cases := []struct {
		name, branch, tool string
		in                 call
		want               string // part of the reason, "" = allowed
	}{
		{"own file", team, "Write", call{"file_path": own, "content": "package a\n"}, ""},
		{"another service", team, "Write", call{"file_path": "services/accounts/a.go", "content": "x"}, "path-ownership"},
		{"secret in the content", team, "Write", call{"file_path": own, "content": "a\nk := \"" + fakeRandom + "\""}, "a.go:2: [secret]"},
		{"secret in an edit", team, "Edit", call{"file_path": own, "old_string": "a", "new_string": fakeRandom}, "[secret]"},
		{"secret in the second edit", team, "MultiEdit", call{"file_path": own, "edits": []call{{"old_string": "a", "new_string": "b"}, {"old_string": "a", "new_string": fakeRandom}}}, "[secret]"},
		{"secret in a notebook", team, "NotebookEdit", call{"notebook_path": "services/orders/a.ipynb", "new_source": fakeRandom}, "[secret]"},
		{"assertion removed", team, "Edit", call{"file_path": "services/orders/a_test.go", "old_string": "x\n" + `t.Fatal("x")`, "new_string": "x\n"}, "test-weakening"},
		{"own service in go.work", team, "Edit", call{"file_path": "go.work", "old_string": "use (\n", "new_string": "use (\n\t./services/orders\n"}, ""},
		{"replace in go.work", team, "Edit", call{"file_path": "go.work", "old_string": "use (\n", "new_string": "replace a => b\nuse (\n"}, "path-ownership"},
		{"rules", team, "Write", call{"file_path": "docs/rules/a.md", "content": "x"}, "protected"},
		{"rules on a admin branch", rules, "Write", call{"file_path": "docs/rules/a.md", "content": "x"}, "protected"},
		{"the guard on a admin branch", rules, "Edit", call{"file_path": "tools/agent-guard/main.go", "old_string": "a", "new_string": "b"}, "protected"},
		{"the hook program", rules, "Write", call{"file_path": "tools/agent-guard/bin/agent-guard.exe", "content": "x"}, "protected"},
		{"git hooks", rules, "Write", call{"file_path": ".git/hooks/pre-commit", "content": "x"}, "protected"},
		{"linter settings on a team", team, "Write", call{"file_path": ".golangci.yml", "content": "x"}, "protected"},
		{"linter settings on a admin branch", rules, "Write", call{"file_path": ".golangci.yml", "content": "x"}, ""},
		{"network path", team, "Write", call{"file_path": "//localhost/d$/x/libs/a.go", "content": "x"}, "network"},
		{"short file name", team, "Write", call{"file_path": "C:/Users/x/CLAUDE~1/settings.json", "content": "x"}, "protected"},
		{"blank in a folder name", rules, "Write", call{"file_path": "docs/a b/../rules/x.md", "content": "x"}, "protected"},
		{"git settings of the user", team, "Write", call{"file_path": "C:/Users/x/.gitconfig", "content": "x"}, "protected"},
		{"git's own files", team, "Write", call{"file_path": ".git/HEAD", "content": "x"}, "protected"},
		{"env file", team, "Write", call{"file_path": "services/orders/.env", "content": "x"}, "secrets"},
		{"file outside the repository", team, "Write", call{"file_path": filepath.Join(other, "note.md"), "content": "x"}, ""},
		{"rules of another clone", team, "Write", call{"file_path": filepath.Join(other, "docs", "rules", "a.md"), "content": "x"}, "protected"},
		{"Claude's notes", team, "Write", call{"file_path": "C:/Users/x/.claude/projects/p/memory/a.md", "content": "x"}, ""},
		{"Claude's settings by a detour", team, "Write", call{"file_path": "C:/Users/x/.claude/projects/../settings.json", "content": "x"}, "protected"},
		{"Claude's settings", team, "Write", call{"file_path": "C:/Users/x/.claude/settings.json", "content": "x"}, "protected"},
		{"on main", "", "Write", call{"file_path": own, "content": "x"}, "[branch]"},
		{"no file", team, "Write", call{"content": "x"}, "no file"},
		{"command", team, "Bash", call{"command": "go test ./..."}, ""},
		{"forbidden command", team, "Bash", call{"command": "git push origin main"}, "own branch"},
		{"forbidden command in Monitor", team, "Monitor", call{"command": "git push origin main"}, "own branch"},
		{"PowerShell escapes", team, "PowerShell", call{"command": "g`it push origin main"}, "own branch"},
		{"no command", team, "Bash", call{}, "no command"},
		{"merge through a connector", team, "mcp__github__merge_pull_request", call{}, "pull request"},
		{"reading through a connector", team, "mcp__github__get_issue", call{}, ""},
		{"example of an env file", team, "Write", call{"file_path": "services/orders/.env.example", "content": "A=x"}, ""},
		{"unknown tool", team, "Teleport", call{}, "unknown tool"},
	}
	repo(t)
	t.Setenv("CLAUDE_PROJECT_DIR", "")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			branch := c.branch
			if branch == "" {
				branch = "main"
			}
			gitDo(t, "symbolic-ref", "HEAD", "refs/heads/"+branch)
			got := hook(t, c.tool, c.in)
			if c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Fatalf("reason = %q, want %q", got, c.want)
			}
			if strings.Contains(got, fakeRandom) {
				t.Fatal("the reason contains the secret")
			}
		})
	}
}

func TestHook_AfterTheSessionMoved(t *testing.T) {
	repo(t)
	gitDo(t, "symbolic-ref", "HEAD", "refs/heads/team/orders/SHOP-2401")
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_PROJECT_DIR", root)
	t.Chdir(t.TempDir())
	own := filepath.Join(root, "services", "orders", "a.go")
	if got := hook(t, "Write", call{"file_path": own, "content": "x"}); got != "" {
		t.Errorf("own file denied: %s", got)
	}
	if got := hook(t, "Write", call{"file_path": strings.ToUpper(filepath.Join(root, "libs", "a.go")), "content": "x"}); got == "" && os.PathSeparator == '\\' {
		t.Error("another case of the repository's path was allowed")
	}
}

// Claude Code keeps worktrees in .claude/worktrees, which is a protected folder of the main checkout.
func TestHook_InAWorktree(t *testing.T) {
	repo(t)
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_PROJECT_DIR", root)
	gitDo(t, "worktree", "add", "-q", "-b", "team/orders/SHOP-2401", ".claude/worktrees/x")
	t.Chdir(".claude/worktrees/x")
	if got := hook(t, "Write", call{"file_path": "services/orders/a.go", "content": "x"}); got != "" {
		t.Errorf("own file denied: %s", got)
	}
	for _, name := range []string{".claude/settings.json", "../../settings.json"} {
		if got := hook(t, "Write", call{"file_path": name, "content": "x"}); !strings.Contains(got, "protected") {
			t.Errorf("%s: reason = %q", name, got)
		}
	}
}

func TestHook_FailsClosed(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("CLAUDE_PROJECT_DIR", "")
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(t.TempDir()))
	for _, in := range []string{"", "{", "[]", `{"tool_name":1}`, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`} {
		if hookRaw(t, in) == "" {
			t.Errorf("allowed %q outside a repository", in)
		}
	}
	var out bytes.Buffer
	if code := claudeHook(t.Context(), "missing.json", &out); code != 0 || !strings.Contains(out.String(), `"deny"`) {
		t.Errorf("missing input: code = %d, output %q", code, out.String())
	}
	if code := claudeHook(t.Context(), "missing.json", brokenWriter{}); code != 2 {
		t.Errorf("code = %d, want 2 when the denial cannot be written", code)
	}
}

func TestHook_DeniesWhenTimeIsUp(t *testing.T) {
	repo(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	if code := claudeHook(ctx, input(t, `{"tool_name":"Bash","tool_input":{"command":"ls"}}`), &out); code != 0 || !strings.Contains(out.String(), `"deny"`) {
		t.Fatalf("code = %d, output %q", code, out.String())
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }
