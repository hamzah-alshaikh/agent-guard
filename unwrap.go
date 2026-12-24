package main

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
)

// command is one program call, after everything in front of it was taken off.
type command struct {
	name       string // lower case, without folder and .exe
	args       []string
	all        []string // every word as written
	files      []string // redirections
	inline     []string // command lines given as one word: env -S "git push ..."
	powershell bool
}

func set(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

var (
	assignment = regexp.MustCompile(`^\w+(\[[^\]]*\])?\+?=`)
	keywords   = set("if then elif else while until do ! time builtin command exec nohup return throw foreach")
	evaluators = set("eval iex invoke-expression") // their arguments are a command line
	shells     = set("bash sh zsh dash ksh pwsh powershell cmd eval iex invoke-expression")
	removers   = set("rm remove-item ri rd rmdir del erase")
	fetchers   = set("curl wget iwr irm invoke-webrequest invoke-restmethod start-bitstransfer")
	movers     = set("cd pushd chdir set-location sl push-location")
	launchers  = set("start-process saps start") // their arguments are one command line, in pieces
	// texts name programs in their arguments without running them, or have folders called cmd or git there.
	texts = set("echo printf write-output write-host grep egrep rg select-string which type man get-command " +
		"cd mv cp ls mkdir touch go")
	packages = set("npm pnpm yarn bun pip pip3 uv apt apt-get brew winget choco scoop") // "npm install git" runs no git
	runs     = set("exec x dlx run tool")                                               // "npm exec git" does

	errHidden = errors.New("a variable hides which program runs")
)

func isPowerShell(name string) bool { return name == "pwsh" || name == "powershell" }

func baseName(word string) string {
	n := strings.ToLower(path.Base(strings.ReplaceAll(word, `\`, "/")))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		n = strings.TrimSuffix(n, ext)
	}
	return n
}

func judged(word string) bool {
	n := baseName(word)
	return n == "git" || n == "gh" || strings.HasPrefix(n, "git-") || shells[n] || removers[n] || fetchers[n]
}

// unwrap finds the program a command really runs. Any program that is not known better may be a launcher, like env,
// xargs, timeout or winpty: then the first judged program among its arguments counts.
func unwrap(s simple, powershell bool) (command, error) {
	c := command{all: s.words, files: s.files, powershell: powershell}
	words, err := stripFront(s, powershell)
	if err != nil || len(words) == 0 {
		return c, err
	}
	first := baseName(words[0])
	if launchers[first] {
		words = strings.FieldsFunc(strings.Join(words, " "), func(r rune) bool { return strings.ContainsRune(" ,:", r) })
		if slices.ContainsFunc(words, judged) && slices.Contains(words, "$()") {
			return c, errHidden // @("push","main")
		}
	}
	words = pipedReader(words)
	if !texts[baseName(words[0])] && !judged(words[0]) {
		c.inline = commandLines(first, words[1:])
		if i := launched(words); i > 0 {
			words = slices.Clone(words[i:])
			if first == "xargs" {
				words = append(words, "$()") // more arguments arrive on stdin
			}
		}
	}
	c.name, c.args = baseName(words[0]), words[1:]
	return c, nil
}

// pipedReader takes "xargs" off when it starts a program that only reads.
func pipedReader(words []string) []string {
	if baseName(words[0]) != "xargs" {
		return words
	}
	i := 1
	for i < len(words) && xargsOption.MatchString(words[i]) {
		i++
	}
	if i < len(words) && readers[baseName(words[i])] {
		return words[i:]
	}
	return words
}

// xargsOption: the harmless options and their numbers. Another one, such as "-I file", could look like a program.
var xargsOption = regexp.MustCompile(`^(-[0rt]+|-[nPL]\d*|\d+|--null|--no-run-if-empty)$`)

// launched is the position of the first judged program that the command starts, -1 = none.
func launched(words []string) int {
	runner := false // "npm exec", after which every program counts
	for i, w := range words {
		if judged(w) {
			return i
		}
		if packages[baseName(w)] && !runner {
			rest := words[i+1:]
			runner = slices.ContainsFunc(rest, func(a string) bool { return runs[a] }) || len(rest) > 0 && judged(rest[0])
			if !runner {
				return -1
			}
		}
	}
	return -1
}

// optionPrefix is what can stand in front of a command line in the same word: env -S'...', alias g='...'.
var optionPrefix = regexp.MustCompile(`^(-S|--split-string=|--exec=|\w+=)`)

// commandLines are the words that hold a whole command line.
func commandLines(program string, words []string) []string {
	var out []string
	for _, w := range words {
		w = optionPrefix.ReplaceAllString(w, "")
		f := strings.Fields(w)
		if len(f) > 1 && (program == "trap" || program == "git" || judged(f[0]) || movers[f[0]]) {
			out = append(out, w)
		}
	}
	return out
}

func stripFront(s simple, powershell bool) ([]string, error) {
	words := s.words
	if powershell {
		return stripPowerShell(words)
	}
	for len(words) > 0 && (keywords[words[0]] || assignment.MatchString(words[0])) {
		words = words[1:]
	}
	if len(words) > 0 && !s.math && strings.Contains(baseName(words[0]), "$") {
		return nil, errHidden
	}
	return words, nil
}

var (
	psType   = regexp.MustCompile(`^(\[[^\]]*\])+$`)
	psVar    = regexp.MustCompile(`^(\[[^\]]*\])*\$[\w:.,{}$\[\]]+$`)
	psOp     = regexp.MustCompile(`(?s)^(?:[-+*/%]|\?\?)?=(.*)$`)
	psAssign = regexp.MustCompile(`(?s)^(?:\[[^\]]*\])*\$[\w:.,{}$\[\]]+?(?:[-+*/%]|\?\?)?=(.*)$`)
)

// stripPowerShell takes off "$x =", "[type]", "return", "&" and ".".
func stripPowerShell(words []string) ([]string, error) {
	for len(words) > 0 {
		if words[0] == "&" || words[0] == "." {
			if words = words[1:]; len(words) == 0 || strings.Contains(baseName(words[0]), "$") {
				return nil, errHidden // & $git, & ('git')
			}
			continue
		}
		rest, found := assigned(words)
		if !found {
			return words, nil
		}
		words = rest
	}
	return nil, nil
}

func assigned(words []string) (rest []string, found bool) {
	w, rest := words[0], words[1:]
	switch {
	case psAssign.MatchString(w):
		return value(psAssign, w, rest), true
	case psVar.MatchString(w) && len(rest) > 0 && psOp.MatchString(rest[0]):
		return value(psOp, rest[0], rest[1:]), true
	}
	return rest, psType.MatchString(w) || w == "$()" || keywords[strings.ToLower(w)]
}

// value is what follows the "=" that pattern finds in w, and the words after it.
func value(pattern *regexp.Regexp, w string, rest []string) []string {
	if v := pattern.FindStringSubmatch(w)[1]; v != "" {
		return slices.Concat([]string{v}, rest)
	}
	return rest
}
