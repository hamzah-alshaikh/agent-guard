package main

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

// names finds protected and secret paths in the words of a command, whatever the program does with them.
type names struct {
	root      string // the repository, as slashed() writes it
	protected *regexp.Regexp
	patterns  [][]string      // the same paths by folder, to compare with wildcards such as docs/r?les
	parents   map[string]bool // folders that hold a protected path, such as docs
}

// secretPath: .env files, the secrets/ folder, private keys, SSH files and stored logins. "d.key" in a program is no file.
var secretPath = regexp.MustCompile(`(^|[^a-z0-9_)\]])\.env|(^|/)\.en?[*?]` +
	`|(^|[^a-z0-9_.-])secrets/|\.claude/\.credentials|\.claude\.json|(^|/)(prod|production|dev|development|staging|test|local)\.env$` +
	`|[a-z0-9_*?\]}-]\.(pem|pfx|p12)([^a-z0-9_.(]|$)|^[^\s()]*[a-z0-9_*?\]}-]\.key$|/[a-z0-9_.*?-]+\.key([^a-z0-9_.(]|$)|[a-z0-9_-]\.key['"]` +
	`|\.(k[*?]|[kp]e[*?])|(^|[^a-z0-9_])id_(rsa|dsa|ecdsa|ed25519)|\.ssh([^a-z0-9_]|$)|github cli/hosts\.yml|gh/hosts\.yml` +
	`|\.git-credentials|[._]netrc|\.aws/credentials|\.docker/config\.json|(~|\$home|(users|home)/[^/]+)/\.npmrc`)

// envExample is a file with fake values that belongs in git.
var envExample = regexp.MustCompile(`\.env(\.[a-z0-9_-]+)*\.(example|sample|template)([^a-z0-9_.-]|$)`)

// secretsCode is source code in a nested folder called secrets, such as internal/secrets/store.go.
var secretsCode = regexp.MustCompile(`[a-z0-9_-]/secrets/(\.\.\.|[^\s"']*\.(go|ts|tsx|js|jsx|py|rs|java|kt|sql|md)([^a-z0-9_.-]|$)|$)`)

func isSecret(text string) bool {
	return secretPath.MatchString(secretsCode.ReplaceAllString(envExample.ReplaceAllString(text, "$3"), " "))
}

// secretFile judges a path of the repository.
func secretFile(p string) bool { return isSecret(slashed(p)) }

// gitSettings hold the hooks and origin/main, where the rules come from. homeSettings can switch git hooks off or change
// what a command means, and may hold logins, so they are not even read.
const gitSettings = `\.git/(hooks|config|info|refs|packed-refs)|bin/agent-guard`
const homeSettings = `\.gitconfig|\.config/git|\.bashrc|\.bash_profile|\.profile|\.zshrc`

var (
	errSecretPath    = errors.New("secrets and keys are never read or written")
	errProtectedPath = errors.New("the command names a protected path, which only the owner changes; cat, grep and git diff may read it")

	shortName  = regexp.MustCompile(`([^/~]{2,})~\d`) // Windows' second name for a long one: CLAUDE~1/settings.json
	droppedEnd = regexp.MustCompile(`([^./ ])[. ]+(/|$)`)
	// folderAlias: Windows opens docs::$INDEX_ALLOCATION/rules as docs/rules.
	folderAlias = regexp.MustCompile(`:\$(index_allocation|i30)`)
)

// newNames leaves the scanner settings out when open is set: for owner branches, and for the scanners themselves.
func newNames(p policy, root string, open bool) names {
	n := names{root: strings.TrimSuffix(slashed(root), "/"), parents: map[string]bool{"": true, ".git": true}}
	parts := []string{gitSettings, homeSettings, `\.mcp\.json`} // the last one names programs that Claude Code starts
	for _, g := range p.Protected {
		if open && slices.Contains(p.ScannerSettings, g) {
			continue
		}
		g = strings.ToLower(strings.TrimSuffix(g, "/**"))
		parts = append(parts, regexp.QuoteMeta(g))
		n.patterns = append(n.patterns, strings.Split(g, "/"))
		for dir := path.Dir(g); dir != "."; dir = path.Dir(dir) {
			n.parents[dir] = true
		}
	}
	n.protected = anyOf(parts...)
	for _, s := range []string{".env", ".ssh", "secrets", "id_rsa", "id_ed25519", "id_ecdsa"} {
		n.patterns = append(n.patterns, []string{s})
	}
	return n
}

func anyOf(patterns ...string) *regexp.Regexp {
	return regexp.MustCompile(`(^|[^a-z0-9_.-])(` + strings.Join(patterns, "|") + `)([^a-z0-9_-]|$)`)
}

// secretNames finds secrets and the user's own settings only.
func secretNames(root string) names {
	n := newNames(policy{}, root, true)
	n.protected = anyOf(homeSettings)
	return n
}

// check judges one word. dirs are the folders relative paths may start from.
func (n names) check(dirs []string, word string) error {
	text := n.inRepo(slashed(word))
	if err := n.match(text); err != nil {
		return err
	}
	if strings.Contains(text, "\n") || len(text) > 1000 {
		return nil // a script or a message, not one path
	}
	pieces := []string{text}
	if !strings.Contains(text, " ") {
		pieces = strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("=:,@", r) })
	}
	for _, piece := range pieces {
		if strings.HasPrefix(piece, "-") {
			continue
		}
		for _, dir := range dirs {
			if err := n.checkPath(n.inRepo(join(dir, piece))); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n names) checkPath(p string) error {
	if n.wildcard(p) {
		return errProtectedPath
	}
	return n.match(p)
}

func (n names) match(text string) error {
	switch {
	case isSecret(text):
		return errSecretPath
	case n.protected.MatchString(text), n.isShortName(text), folderAlias.MatchString(text):
		return errProtectedPath
	}
	return nil
}

// isShortName: the short name starts like a protected one. Others, such as SOMEON~1, are left alone.
func (n names) isShortName(text string) bool {
	for _, m := range shortName.FindAllStringSubmatch(text, -1) {
		for _, parts := range n.patterns {
			if slices.ContainsFunc(parts, func(p string) bool { return strings.HasPrefix(strings.TrimLeft(p, "."), m[1]) }) {
				return true
			}
		}
	}
	return false
}

// isParent: moving or deleting this folder takes a protected path with it.
func (n names) isParent(dirs []string, word string) bool {
	return slices.ContainsFunc(dirs, func(dir string) bool { return n.parents[n.inRepo(join(dir, word))] })
}

// inRepo makes paths inside the repository relative, so a worktree under .claude/worktrees is not itself protected.
func (n names) inRepo(text string) string {
	if n.root == "" {
		return text
	}
	if text == n.root {
		return ""
	}
	text = strings.ReplaceAll(text, n.root+"/", "")
	if strings.Contains(text, "..") {
		return text // ".claude/projects/../settings.json"
	}
	return strings.ReplaceAll(text, "/.claude/projects/", "/") // Claude's own notes in the home folder, not settings
}

// wildcard compares docs/r?les with docs/rules.
func (n names) wildcard(p string) bool {
	if !strings.ContainsAny(p, "*?[") {
		return false
	}
	parts := strings.Split(strings.ReplaceAll(p, "[!", "[^"), "/")
	for i := range parts {
		for _, want := range n.patterns {
			if len(parts)-i >= len(want) && matchParts(parts[i:], want) {
				return true
			}
		}
	}
	return false
}

// matchParts leaves out parts that start with * or have fewer than three plain characters: they match far too much.
func matchParts(parts, want []string) bool {
	for i, w := range want {
		plain := len(parts[i]) - strings.Count(parts[i], "*") - strings.Count(parts[i], "?")
		if strings.HasPrefix(parts[i], "*") || plain < 3 {
			return false
		}
		if ok, err := path.Match(parts[i], w); err != nil || !ok {
			return false
		}
	}
	return true
}

var (
	unixDrive = regexp.MustCompile(`^/([a-z])/`)
	absolute  = regexp.MustCompile(`^(/|~|\$|[a-z]:)`)
)

// slashed writes a path in one way: lower case, forward slashes, D:/ instead of Git Bash's /d/, and without the dots and
// blanks at the end of a name, which Windows drops.
func slashed(p string) string {
	p = strings.ReplaceAll(strings.ToLower(p), `\`, "/")
	return unixDrive.ReplaceAllString(droppedEnd.ReplaceAllString(p, "$1$2"), "$1:/")
}

func join(dir, p string) string {
	p = slashed(p)
	if p == "" || dir == "" || absolute.MatchString(p) {
		return path.Clean(p)
	}
	return path.Join(dir, p)
}
