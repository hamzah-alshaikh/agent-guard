package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// repo creates a git repository with one commit, origin/main pointing at it, and makes it the working directory.
func repo(t *testing.T) {
	t.Helper()
	config := testPolicy(t)
	t.Chdir(t.TempDir())
	for _, name := range []string{"GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"} {
		t.Setenv(name, "") // restored after the test
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	gitDo(t, "init", "-q", "-b", "main")
	for _, kv := range [][2]string{{"user.name", "Test"}, {"user.email", "test@example.invalid"}, {"commit.gpgsign", "false"},
		{"core.hooksPath", ".no-hooks"}, {"core.autocrlf", "false"}} {
		gitDo(t, "config", kv[0], kv[1])
	}
	write(t, "libs/go/price/a_test.go", "package price\n")
	write(t, configFile, config)
	write(t, "README.md", "one\ntwo\n")
	write(t, "go.work", "go 1.27\n\nuse (\n\t./libs/go/price\n)\n")
	commit(t)
	gitDo(t, "update-ref", "refs/remotes/origin/main", "HEAD")
}

func gitDo(t *testing.T, args ...string) {
	t.Helper()
	if _, err := git(t.Context(), args...); err != nil {
		t.Fatal(err)
	}
}

func commit(t *testing.T) {
	t.Helper()
	gitDo(t, "add", "-A")
	gitDo(t, "commit", "-q", "-m", "x")
}

func write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func guard(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	return run(t.Context(), args, &out), out.String()
}

func TestRun_CI(t *testing.T) {
	cases := []struct {
		name, branch string
		edit         func(t *testing.T)
		code         int
		want         string
	}{
		{"nothing changed", "main", func(*testing.T) {}, 0, ""},
		{"own path", "platform/x", func(t *testing.T) { write(t, "libs/a.go", "package a\n") }, 0, ""},
		{"admin path", "platform/x", func(t *testing.T) { write(t, "docs/rules/a.md", "x\n") }, 1, "agent-guard: docs/rules/a.md"},
		{"name git would quote", "platform/x", func(t *testing.T) { write(t, "docs/rules/é.md", "x\n") }, 1, "docs/rules/é.md"},
		{"deleted test", "platform/x", func(t *testing.T) { gitDo(t, "rm", "-q", "libs/go/price/a_test.go") }, 1, "test-weakening"},
		{"renamed test", "platform/x", func(t *testing.T) {
			gitDo(t, "mv", "libs/go/price/a_test.go", "libs/go/price/a.go")
		}, 1, "test-weakening"},
		{"tag called origin/main", "platform/x", func(t *testing.T) {
			write(t, "docs/rules/a.md", "x\n")
			commit(t)
			gitDo(t, "tag", "origin/main")
			write(t, "libs/a.go", "package a\n")
		}, 1, "docs/rules/a.md"},
		{"new service in go.work", "team/orders/SHOP-3403-b", func(t *testing.T) {
			write(t, "go.work", "go 1.27\n\nuse (\n\t./libs/go/price\n\t./services/search\n)\n")
			write(t, "services/search/go.mod", "module x\n")
		}, 0, ""},
		{"replace in go.work", "team/orders/SHOP-3403-b", func(t *testing.T) {
			write(t, "go.work", "go 1.27\n\nuse (\n\t./libs/go/price\n\t./services/search\n)\n\nreplace example.com/a => ./services/search\n")
		}, 1, "go.work: [path-ownership]"},
		{"library swapped for the own service in go.work", "team/orders/SHOP-3403-b", func(t *testing.T) {
			write(t, "go.work", "go 1.27\n\nuse (\n\t./services/search\n)\n")
		}, 1, "go.work: [path-ownership]"},
		{"symlink", "platform/x", func(t *testing.T) { link(t, "120000", "libs/h.go") }, 1, "[link]"},
		{"submodule hidden by git config", "platform/x", func(t *testing.T) {
			gitDo(t, "config", "diff.ignoreSubmodules", "all")
			link(t, "160000", "docs/rules/sub")
		}, 1, "docs/rules/sub"},
		{"secret in a file marked binary", "platform/x", func(t *testing.T) {
			write(t, "libs/.gitattributes", "* -diff\n")
			write(t, "libs/a.txt", "one\n"+fakeRandom+"\n")
		}, 1, "libs/a.txt:2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo(t)
			if c.branch != "main" {
				gitDo(t, "switch", "-q", "-c", c.branch)
				c.edit(t)
				gitDo(t, "add", "--ignore-removal", ".")
				gitDo(t, "commit", "-q", "-m", "x")
			}
			code, out := guard(t, "ci")
			if code != c.code || !strings.Contains(out, c.want) {
				t.Fatalf("code = %d, want %d; output:\n%s", code, c.code, out)
			}
		})
	}
}

// link stages a symlink (120000) or submodule (160000) without needing one on disk.
func link(t *testing.T, mode, name string) {
	t.Helper()
	object := "HEAD"
	if mode == "120000" {
		object = "HEAD:README.md"
	}
	hash, err := git(t.Context(), "rev-parse", object)
	if err != nil {
		t.Fatal(err)
	}
	gitDo(t, "update-index", "--add", "--cacheinfo", mode+","+strings.TrimSpace(hash)+","+name)
}

func TestRun_CI_FromASubfolder(t *testing.T) {
	repo(t)
	gitDo(t, "config", "diff.relative", "true")
	gitDo(t, "switch", "-q", "-c", "platform/x")
	write(t, "docs/rules/a.md", "x\n")
	commit(t)
	t.Chdir("libs")
	if code, out := guard(t, "ci"); code != 1 {
		t.Fatalf("a change outside the current folder was not seen: %s", out)
	}
}

func TestRun_CI_IgnoresReplacedCommits(t *testing.T) {
	repo(t)
	gitDo(t, "switch", "-q", "-c", "platform/x")
	write(t, "docs/rules/a.md", "x\n")
	commit(t)
	gitDo(t, "branch", "changed")
	gitDo(t, "switch", "-q", "-c", "clean", "main")
	gitDo(t, "commit", "-q", "--allow-empty", "-m", "x")
	gitDo(t, "switch", "-q", "platform/x")
	gitDo(t, "replace", "changed", "clean")
	if code, out := guard(t, "ci"); code != 1 {
		t.Fatalf("a replaced commit hid a change: %s", out)
	}
}

func TestRun_CI_FailsClosedWithoutBase(t *testing.T) {
	repo(t)
	gitDo(t, "update-ref", "-d", "refs/remotes/origin/main")
	if code, _ := guard(t, "ci"); code == 0 {
		t.Fatal("passed without origin/main")
	}
}

// A branch that loosens the rules is judged by main's copy.
func TestRun_RulesComeFromMain(t *testing.T) {
	repo(t)
	gitDo(t, "switch", "-q", "-c", "platform/x")
	write(t, configFile, "branches: [{match: '.+', paths: ['**'], owner: true}]\n")
	write(t, "services/a.go", "package a\n")
	write(t, ".gitattributes", "*.yaml diff=x\n")
	gitDo(t, "config", "diff.x.textconv", "echo")
	for _, mode := range []string{"pre-commit", "ci"} {
		gitDo(t, "add", "-A")
		if mode == "ci" {
			gitDo(t, "commit", "-q", "-m", "x")
		}
		code, out := guard(t, mode)
		if code != 1 || !strings.Contains(out, configFile+": [protected]") || !strings.Contains(out, "services/a.go: [path-ownership]") {
			t.Errorf("%s: code = %d, output:\n%s", mode, code, out)
		}
	}
	gitDo(t, "switch", "-q", "main")
	gitDo(t, "rm", "-q", configFile)
	gitDo(t, "commit", "-q", "-m", "x")
	gitDo(t, "update-ref", "refs/remotes/origin/main", "main")
	if code, out := guard(t, "ci"); code != 1 || !strings.Contains(out, "nothing is allowed") {
		t.Errorf("without rules: code = %d, output:\n%s", code, out)
	}
}

func TestRun_PreCommit(t *testing.T) {
	repo(t)
	gitDo(t, "switch", "-q", "-c", "platform/x")
	write(t, "docs/rules/a.md", "x\n")
	if code, out := guard(t, "pre-commit"); code != 0 {
		t.Fatalf("an unstaged file must not count: %s", out)
	}
	gitDo(t, "add", "-A")
	// The index decides, not the arguments: lefthook leaves deleted files out of {staged_files}.
	if code, _ := guard(t, "pre-commit", "libs/a.go"); code != 1 {
		t.Fatalf("code = %d, want 1", code)
	}
}

func TestRun_PreCommit_MergeOfMainIsNotTheTeamsChange(t *testing.T) {
	repo(t)
	gitDo(t, "switch", "-q", "-c", "platform/x")
	write(t, "libs/a.go", "package a\n")
	commit(t)
	gitDo(t, "switch", "-q", "main")
	write(t, "docs/rules/a.md", "x\n")
	commit(t)
	gitDo(t, "update-ref", "refs/remotes/origin/main", "main")
	gitDo(t, "switch", "-q", "platform/x")
	gitDo(t, "merge", "-q", "--no-commit", "--no-ff", "main")
	if code, out := guard(t, "pre-commit"); code != 0 {
		t.Fatalf("merging main was blocked: %s", out)
	}
	write(t, "docs/rules/b.md", "smuggled\n")
	gitDo(t, "add", "-A")
	if code, out := guard(t, "pre-commit"); code != 1 || !strings.Contains(out, "docs/rules/b.md") {
		t.Fatalf("a change hidden in the merge passed: %d %s", code, out)
	}
}

func TestRun_PreCommit_OnlyMainIsTrustedInAMerge(t *testing.T) {
	repo(t)
	gitDo(t, "switch", "-q", "-c", "admin/evil")
	write(t, "docs/rules/a.md", "x\n")
	commit(t)
	gitDo(t, "switch", "-q", "-c", "platform/x", "main")
	gitDo(t, "merge", "-q", "--no-commit", "--no-ff", "admin/evil")
	if code, _ := guard(t, "pre-commit"); code != 1 {
		t.Fatal("merging an unreviewed branch passed")
	}
	gitDo(t, "merge", "--abort")
	gitDo(t, "tag", "MERGE_HEAD", "admin/evil")
	write(t, "docs/rules/a.md", "x\n")
	gitDo(t, "add", "-A")
	if code, _ := guard(t, "pre-commit"); code != 1 {
		t.Fatal("a tag called MERGE_HEAD was trusted")
	}
}

func TestRun_CommitMsgAndUsage(t *testing.T) {
	repo(t)
	write(t, "good", "feat: x (SHOP-1103)\n")
	write(t, "bad", "x\n")
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"commit-msg", "good"}, 0},
		{[]string{"commit-msg", "bad"}, 1},
		{[]string{"commit-msg", "missing"}, 1},
		{[]string{"commit-msg"}, 1},
		{[]string{"nonsense"}, 1},
		{nil, 1},
	} {
		if code, out := guard(t, c.args...); code != c.code {
			t.Errorf("%v: code = %d, want %d (%s)", c.args, code, c.code, out)
		}
	}
}

func TestParsePatch(t *testing.T) {
	// The added line that looks like a file header is content: hunk lengths decide, not prefixes.
	patch := "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1 +1,2 @@\n-old\n\\ No newline at end of file\n" +
		"+diff --git a/y b/y\n+new\ndiff --git a/z b/z\nnew file mode 100644\n"
	got, err := parsePatch(patch)
	if err != nil {
		t.Fatal(err)
	}
	want := []change{{Added: []line{{1, "diff --git a/y b/y"}, {2, "new"}}, Removed: []line{{1, "old"}}}, {}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	got, err = parsePatch("diff --git a/x b/x\nold mode 100644\nnew mode 100755\n")
	if err != nil || len(got) != 1 || !got[0].Mode || got[0].Link {
		t.Errorf("mode change: got %+v, %v", got, err)
	}
	for _, bad := range []string{"junk\n", "diff --git a/x b/x\n@@ -1 +1,9 @@\n+a\n", "diff --git a/x b/x\n@@ bad @@\n",
		"diff --git a/x b/x\n@@ -0,0 +1 @@\n?a\n"} {
		if _, err := parsePatch(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
