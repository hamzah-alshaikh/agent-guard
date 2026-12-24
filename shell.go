package main

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

// shellGuard judges one shell command. It is an early warning, not a wall: a script that is written first and run later,
// or a name built from variables, is not seen (README.md). The CI guard and the ruleset on main are the authority.
type shellGuard struct {
	names  names
	scan   names // for the scanners, which name their own settings
	secret names // for programs that only read: they may name protected paths, but no secrets
	branch string
	// dirs are all folders the command visits. A path is checked from each of them: which one counts depends on
	// subshells, pipes and conditions.
	dirs  []string
	feeds bool // the line may hand a reader's output to a program that writes: "rm $(ls docs/rules)"
}

func newShellGuard(p policy, root, cwd, branch string) *shellGuard {
	return &shellGuard{names: newNames(p, root, p.isOwner(branch)), scan: newNames(p, root, true), secret: secretNames(root), branch: branch, dirs: []string{slashed(cwd)}}
}

const (
	maxNesting = 5 // bash -c "bash -c ..."
	maxDirs    = 50
)

func (g *shellGuard) check(text string, powershell bool) error { return g.nested(text, powershell, 0) }

func (g *shellGuard) nested(text string, powershell bool, level int) error {
	if level > maxNesting {
		return errUnreadable
	}
	s, err := readScript(text, powershell)
	if err != nil {
		return err
	}
	var commands []command
	for _, written := range s.commands {
		c, err := unwrap(written, powershell)
		if err != nil {
			return err
		}
		commands = append(commands, c)
		g.feeds = g.feeds || c.takesNames()
	}
	for _, c := range commands {
		if err := g.command(c, level); err != nil {
			return err
		}
	}
	return g.inputs(commands, s.bodies, level)
}

// inputs judges here-documents and printed text, on a line that also starts a program that could run them.
func (g *shellGuard) inputs(commands []command, bodies []string, level int) error {
	var printed []string
	for _, c := range commands {
		printed = append(printed, printedText(c)...)
	}
	for _, c := range commands {
		if !interpreters[c.name] && (c.powershell || c.name != "." && c.name != "source") {
			continue
		}
		for _, b := range slices.Concat(bodies, printed) {
			if err := g.input(c.name, b, level); err != nil {
				return err
			}
		}
	}
	return nil
}

var (
	interpreters = set("bash sh zsh dash ksh pwsh powershell cmd iex invoke-expression python python3 py node perl ruby php")
	printers     = set("echo printf write-output")
	namesProgram = regexp.MustCompile(`(?i)\b(git|gh|rm|curl|wget|remove-item)\b`)
)

// printedText is what a command writes to the next one: echo "..." | sh, or a bare string in PowerShell.
func printedText(c command) []string {
	if c.powershell && len(c.all) == 1 && strings.ContainsAny(c.all[0], " \n") {
		return c.all
	}
	if !printers[c.name] {
		return nil
	}
	var words, lines []string
	for _, a := range c.args {
		if !strings.HasPrefix(a, "-") {
			words = append(words, a)
		}
		if strings.Contains(a, " ") {
			lines = append(lines, a)
		}
	}
	return append(lines, strings.Join(words, " "))
}

func (g *shellGuard) input(program, text string, level int) error {
	if err := g.names.check(g.dirs, text); err != nil {
		return err
	}
	if !shells[program] && program != "." && program != "source" {
		return nil
	}
	err := g.nested(text, isPowerShell(program) || evaluators[program], level+1)
	if errors.Is(err, errUnreadable) && !namesProgram.MatchString(text) {
		return nil // echo "it's running" && bash x.sh
	}
	return err
}

// ---- one command

// hookSwitch finds the variables that switch git hooks off or make git run another program, however they are set.
var hookSwitch = regexp.MustCompile(`(?i)^(\$env:|\$\{env:)?(LEFTHOOK\w*|HUSKY|(?-i:SKIP)|GIT_(CONFIG|SSH|EXTERNAL_DIFF)\w*|XDG_CONFIG_HOME)\}?\+?=|env:[\\/]?(LEFTHOOK|HUSKY|SKIP|GIT_CONFIG|GIT_SSH|XDG_CONFIG_HOME)|^\$\{?env:HOME\}?=|::SetEnvironmentVariable`)

// switchesHooks: also another home folder for git, where its settings are.
func (c command) switchesHooks() bool {
	newHome := (c.name == "" || c.name == "git" || c.name == "export" || shells[c.name]) && slices.ContainsFunc(c.all, func(a string) bool { return strings.HasPrefix(a, "HOME=") })
	return newHome || c.name == "setx" || slices.ContainsFunc(c.all, hookSwitch.MatchString)
}

func (g *shellGuard) command(c command, level int) error {
	if c.switchesHooks() {
		return errHooksStayOn
	}
	if movers[c.name] {
		if err := g.move(c.args); err != nil {
			return err
		}
	}
	if err := g.nameCheck(c); err != nil {
		return err
	}
	for _, line := range c.inline {
		if err := g.nested(line, c.powershell, level+1); err != nil {
			return err
		}
	}
	return g.program(c, level)
}

func (g *shellGuard) program(c command, level int) error {
	switch {
	case c.name == "git":
		return g.git(c, level)
	case strings.HasPrefix(c.name, "git-"): // git-push is the same program as git push
		return g.git(command{args: append([]string{c.name[len("git-"):]}, c.args...)}, level)
	case c.name == "gh":
		return gh(c.args)
	case shells[c.name]:
		return g.shell(c, level)
	case removers[c.name]:
		return remove(c)
	case fetchers[c.name]:
		return fetch(c)
	case slices.Contains(c.all, "uninstall") && slices.ContainsFunc(c.all, func(a string) bool { return hookManagers[baseName(a)] }):
		return errHooksStayOn
	case g.installsGuard(c):
		return errors.New("a person installs the guard and sets it up")
	}
	return nil
}

// installsGuard: a session could install a changed guard in place of the released one, or let init write protected files.
func (g *shellGuard) installsGuard(c command) bool {
	if texts[c.name] && c.name != "go" || c.onlyReads() {
		return false
	}
	// Every word counts, whatever stands in front: env go install ..., env -S "go install ...", Start-Process go 'install','...'
	words := strings.FieldsFunc(strings.ToLower(strings.Join(c.all, " ")), func(r rune) bool { return strings.ContainsRune(" ,\"'()\n\t", r) })
	if slices.Contains(words, "install") && slices.ContainsFunc(words, guardProgram.MatchString) {
		return true
	}
	for i := range words {
		if g.startsGuardSetup(words[:i], words[i:], g.dirsOf(c)) {
			return true
		}
	}
	return slices.Contains(words, "guard:install")
}

// startsGuardSetup: the first of words is the guard's init, or go building a guard. before is what stands in front of it.
func (g *shellGuard) startsGuardSetup(before, words, dirs []string) bool {
	switch name := baseName(words[0]); {
	case name == "agent-guard":
		return slices.Contains(words, "init") || slices.Contains(before, "xargs")
	case goProgram.MatchString(name):
		return g.goInstallsGuard(words[1:], dirs)
	}
	return false
}

// guardProgram: github.com/x/agent-guard@v1 or ./agent-guard, not ../agent-guard-site.
var guardProgram = regexp.MustCompile(`(^|[/\\=])agent-guard(\.exe)?([/@]|$)`)

var goProgram = regexp.MustCompile(`^go(\d[\w.]*)?$`) // also go1.27.5

func (g *shellGuard) goInstallsGuard(args, dirs []string) bool {
	guard := func(a string) bool { return strings.Contains(a, "agent-guard") }
	named := slices.ContainsFunc(args, guard)
	if !slices.Contains(args, "install") {
		return named && slices.Contains(args, "run") && slices.Contains(args, "init")
	}
	released := slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "@") }) // not the current folder
	if released {
		return named || slices.ContainsFunc(args, func(a string) bool { return strings.Contains(a, "...") }) // any program may be among them
	}
	return named || slices.ContainsFunc(dirs, guard)
}

var hookManagers = set("lefthook pre-commit husky")

// ---- paths

// folderOption: git, go, make and tar work in another folder with -C.
var folderOption = regexp.MustCompile(`^(?:-C=?|--directory=|--cwd=)(.*)$`)

// variable matches up to the last variable or substitution.
var variable = regexp.MustCompile(`^.*\$(\(\)|\{[^}]*\}|\w+)`)

// move adds the folders a cd can lead to.
func (g *shellGuard) move(args []string) error {
	for _, a := range args {
		if _, dir, ok := strings.Cut(a, ":"); ok && strings.HasPrefix(a, "-") {
			a = dir // -Path:docs
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if i := variable.FindStringIndex(a); i != nil { // "$ROOT/docs": most likely the repository's folder
			a = g.names.root + "/" + a[i[1]:]
		}
		g.dirs = g.with(a)
	}
	if len(g.dirs) > maxDirs {
		return errUnreadable
	}
	return nil
}

func (g *shellGuard) with(folder string) []string {
	dirs := slices.Clone(g.dirs)
	for _, d := range g.dirs {
		if next := join(d, folder); !slices.Contains(dirs, next) {
			dirs = append(dirs, next)
		}
	}
	return dirs
}

// nameCheck refuses protected and secret paths for every program, except inside messages and search patterns.
func (g *shellGuard) nameCheck(c command) error {
	dirs := g.dirsOf(c)
	n, skip := g.wordRules(c)
	if c.installs() {
		return errors.New("a person installs programs")
	}
	for i, w := range c.all {
		if skip(i) || c.runsGuard(i) {
			continue
		}
		if err := n.check(dirs, w); err != nil {
			return err
		}
	}
	for _, f := range c.files {
		if err := g.names.check(dirs, f); err != nil {
			return err
		}
		if slices.ContainsFunc(dirs, func(d string) bool { return gitFile.MatchString(g.names.inRepo(join(d, f))) }) {
			return errProtectedPath
		}
	}
	return g.folders(c, dirs)
}

// runsGuard: the word is the guard as the program to run, not as a file to change. In PowerShell the first word may be a
// plain string ($p = "...", '...' | Remove-Item), so only "&" shows that it runs.
func (c command) runsGuard(i int) bool {
	return c.name == "agent-guard" && i == len(c.all)-len(c.args)-1 && (!c.powershell || i > 0 && c.all[i-1] == "&")
}

// installs: a word names the folder of installed Go programs, where the guard itself is.
func (c command) installs() bool {
	if c.onlyReads() || movers[c.name] || c.name == "export" {
		return false
	}
	return slices.ContainsFunc(c.args, func(a string) bool { return installFolder.MatchString(slashed(a)) })
}

// wordRules returns what this program may name, and which of its words are no paths.
func (g *shellGuard) wordRules(c command) (n names, skip func(int) bool) {
	switch {
	case c.name == "golangci-lint" || c.name == "semgrep" || c.name == "gitleaks":
		return g.scan, c.message()
	case g.feeds || !c.onlyReads():
		return g.names, c.message()
	case printers[c.name]:
		return g.secret, func(int) bool { return true } // text; where it goes is judged by its redirection
	}
	return g.secret, c.message()
}

var gitFile = regexp.MustCompile(`(^|/)\.git(/|$)`)

// dirsOf adds the folder that an option such as -C names.
func (g *shellGuard) dirsOf(c command) []string {
	dirs := g.dirs
	for i, w := range c.all {
		m := folderOption.FindStringSubmatch(w)
		switch {
		case m == nil:
		case m[1] != "":
			dirs = g.with(m[1])
		case i+1 < len(c.all):
			dirs = g.with(c.all[i+1])
		}
	}
	return dirs
}

// folders refuses to delete, move or overwrite a whole folder that holds protected paths, and to copy secrets away.
func (g *shellGuard) folders(c command, dirs []string) error {
	if !folderPrograms[c.name] && !removers[c.name] {
		return nil
	}
	plain := slices.DeleteFunc(slices.Clone(c.args), func(a string) bool { return strings.HasPrefix(a, "-") })
	if slices.ContainsFunc(plain, func(a string) bool { return path.Base(slashed(a)) == "secrets" }) {
		return errSecretPath
	}
	if slices.ContainsFunc(changedFolders(c, plain), func(a string) bool { return g.names.isParent(dirs, a) }) {
		return errProtectedPath
	}
	if len(plain) > 1 && (copiers[c.name] || folderMovers[c.name]) {
		return g.copied(plain[:len(plain)-1], plain[len(plain)-1], dirs)
	}
	return nil
}

// copied judges the files that a copy creates: "mv /tmp/rules docs" writes docs/rules.
func (g *shellGuard) copied(sources []string, target string, dirs []string) error {
	if gitFile.MatchString(slashed(target)) {
		return errProtectedPath
	}
	for _, source := range sources {
		if err := g.names.check(dirs, target+"/"+path.Base(slashed(source))); err != nil {
			return err
		}
		if strings.HasSuffix(slashed(source), "/.git") {
			return errProtectedPath
		}
	}
	return nil
}

// changedFolders are the arguments that a command deletes, moves away or overwrites as a whole.
func changedFolders(c command, plain []string) []string {
	if len(plain) == 0 {
		return nil
	}
	last := len(plain) - 1
	switch {
	case removers[c.name]:
		return removed(c, plain)
	case c.name == "find" && deletesFolder(c.args, plain[0]):
		return plain[:1]
	case folderMovers[c.name]:
		return plain[:last]
	case copiers[c.name] && isRecursive(c.args) && slices.ContainsFunc(plain[:last], copiesContents):
		return plain[last:]
	}
	return nil
}

// deletesFolder: "find . -name x -delete" is a cleanup, "find docs -delete" is not.
func deletesFolder(args []string, folder string) bool {
	return slices.Contains(args, "-delete") && (folder != "." || !slices.Contains(args, "-name"))
}

// removed reads a recursive "docs/*" as docs.
func removed(c command, words []string) []string {
	if !isRecursive(c.args) && !c.powershell {
		return words
	}
	var out []string
	for _, w := range words {
		if strings.Trim(w, "*") == "" {
			w = "."
		}
		out = append(out, strings.TrimSuffix(strings.TrimRight(w, "*"), "/"))
	}
	return out
}

// copiesContents: "cp -r x/. docs" writes into docs itself, "cp -r x docs" makes docs/x.
func copiesContents(source string) bool {
	return strings.HasSuffix(source, "/.") || strings.HasSuffix(source, "/*") || strings.HasSuffix(source, "/")
}

var (
	folderMovers   = set("mv move-item mi ren rni rename-item")
	copiers        = set("cp rsync scp copy-item cpi")
	folderPrograms = set("mv move-item mi ren rni rename-item cp rsync scp copy-item cpi tar zip find")
	installFolder  = regexp.MustCompile(`(^|/)go/bin/?$|\$(\(\)|\{?gopath[^/]*\}?|\{gopath.*\})/bin/?$|\$\{?gobin\}?/?$`)
)

// textWords tells which words are text and not paths: the word after an option, or a word that starts with one.
type textWords struct{ after, inWord *regexp.Regexp }

var (
	never     = regexp.MustCompile(`[^\s\S]`)
	textAfter = map[string]textWords{
		"git":  {regexp.MustCompile(`^(-[aesqv]*m|--message)$`), regexp.MustCompile(`(?s)^(-[aesqv]*m.|--message=)`)},
		"gh":   {regexp.MustCompile(`^(-[tbSq]|--title|--body|--search|--jq)$`), regexp.MustCompile(`(?s)^--(title|body|search|jq)=`)},
		"psql": {regexp.MustCompile(`^-c$`), never},
		"go":   {regexp.MustCompile(`^-run$`), never},
	}
	withMessage = set("commit tag merge stash notes") // elsewhere git's -m means something else
	searchers   = set("jq rg grep egrep")
	searchFlags = regexp.MustCompile(`^-[rnilEowvHhcs]+$`)
	psField     = regexp.MustCompile(`^\$[\w.]+$`) // $x.Key
)

// message returns a test for the words that are messages, search patterns or PowerShell fields.
func (c command) message() func(i int) bool {
	t, ok := textAfter[c.name]
	if sub, _, _ := gitSubcommand(c.args); !ok || c.name == "git" && !withMessage[sub] {
		t = textWords{never, never}
	}
	pattern := -1
	if searchers[c.name] {
		pattern = c.firstPattern()
	}
	return func(i int) bool {
		if i == pattern || t.inWord.MatchString(c.all[i]) || i > 0 && t.after.MatchString(c.all[i-1]) {
			return true
		}
		return c.powershell && psField.MatchString(c.all[i])
	}
}

// firstPattern is the position of a search program's pattern, -1 when an option gives it or takes a value.
func (c command) firstPattern() int {
	for i := 1; i < len(c.all); i++ {
		a := c.all[i]
		if !strings.HasPrefix(a, "-") {
			return i
		}
		if !searchFlags.MatchString(a) {
			return -1
		}
	}
	return -1
}

// ---- shells

func (g *shellGuard) shell(c command, level int) error {
	i := slices.IndexFunc(c.args, func(a string) bool { return startsCommand(c.name, strings.ToLower(a)) })
	options := c.args
	if i >= 0 {
		options = c.args[:i]
	}
	switch {
	case isPowerShell(c.name):
		if slices.ContainsFunc(options, isEncoded) {
			return errors.New("an encoded command cannot be read")
		}
		if i < 0 && slices.ContainsFunc(options, isFileOption) {
			return nil
		}
	case i < 0 && !evaluators[c.name]:
		return nil // a script file, or stdin
	}
	return g.nested(unescaped(c.name, strings.Join(c.args[i+1:], " ")), isPowerShell(c.name) || evaluators[c.name] && c.name != "eval", level+1)
}

func unescaped(shell, line string) string {
	if shell == "cmd" {
		return strings.ReplaceAll(line, "^", "")
	}
	return line
}

// isEncoded: PowerShell's -EncodedCommand and its short forms, not -ExecutionPolicy.
func isEncoded(a string) bool {
	a = strings.ToLower(a)
	return strings.HasPrefix(a, "-e") && !strings.HasPrefix(a, "-ex") && a != "-ep"
}

func isFileOption(a string) bool { return len(a) > 1 && strings.HasPrefix("-file", strings.ToLower(a)) }

var cmdRuns = regexp.MustCompile(`/[ckr]$`)

// startsCommand: the option after which a shell takes a command line: -c, -lc, -Command, /c.
func startsCommand(shell, option string) bool {
	switch {
	case evaluators[shell]:
		return false
	case shell == "cmd":
		return cmdRuns.MatchString(option)
	case isPowerShell(shell):
		return strings.HasPrefix(option, "-c")
	}
	return hasFlag([]string{option}, 'c', "")
}
