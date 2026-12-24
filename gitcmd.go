package main

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The git and gh commands a session may not run.

var (
	errHooksStayOn = errors.New("git hooks stay on")
	errRiskyConfig = errors.New("this git setting can switch off hooks, run a program or redirect a push")
	errNoForce     = errors.New("no force, mirror, all, prune or delete pushes")
	errPushTarget  = errors.New("push only to your own branch, by its name; the main branch changes through a pull request")
	errMainRef     = errors.New("the main branch on origin holds the rules; only a plain fetch updates it")
	errReadOnlyAPI = errors.New("gh api may only read, and not merge or protection settings")

	riskyConfig = regexp.MustCompile(`(?is)^(core\.(hookspath|fsmonitor|sshcommand)|core\.(pager|editor)=.*\s|core\.worktree|alias\.|include|push\.|url\.|credential|` +
		`diff\.external|diff\..*\.(textconv|command)|filter\.|merge\..*\.driver|remote\..*\.(url|push|mirror|fetch))`)
	// gitRefused rewrite or publish history behind the hooks' back, or print the stored login.
	gitRefused = regexp.MustCompile(`\$|^(update-ref|filter-branch|filter-repo|replace|send-pack|fast-import|credential.*)$`)
	// gitValued are git's own options that take the next word as their value.
	gitValued = set("-c -C --git-dir --work-tree --namespace --attr-source --super-prefix")
)

func (g *shellGuard) git(c command, level int) error {
	sub, args, err := gitSubcommand(c.args)
	if err != nil {
		return err
	}
	if err := refusedGit(sub, args); err != nil {
		return err
	}
	switch sub {
	case "switch", "checkout", "branch", "symbolic-ref":
		g.follow(sub, args, len(g.dirsOf(c)) > 1)
	case "submodule", "rebase", "bisect": // they can run a command
		return g.launched(args, level)
	case "push":
		return g.push(args)
	case "subtree":
		if i := slices.Index(args, "push"); i >= 0 {
			return g.push(args[i+1:])
		}
	case "rm", "mv":
		if !slices.Contains(args, "--cached") {
			return g.folders(command{name: sub, args: args}, g.dirsOf(c))
		}
	}
	return nil
}

// follow notes the branch that later pushes on the line would go to.
func (g *shellGuard) follow(sub string, args []string, elsewhere bool) {
	if slices.Contains(args, "--") {
		return // git checkout main -- file
	}
	to := newBranch(sub, args)
	switch {
	case slices.ContainsFunc(args, goesBack.MatchString):
		g.branch = "" // unknown, so a push must name its branch
	case to != "" && !mainBranch.named.MatchString(to):
		if !elsewhere { // another folder may be another repository
			g.branch = to
		}
	case slices.ContainsFunc(args, mainBranch.named.MatchString):
		g.branch = mainBranch.name
	}
}

var goesBack = regexp.MustCompile(`^(-|@\{-\d+\})$`)

// newBranch is the branch that switch or checkout certainly goes to, "" = unknown.
func newBranch(sub string, args []string) string {
	if i := slices.IndexFunc(args, createsBranch.MatchString); i >= 0 && i+1 < len(args) && sub != "branch" {
		return args[i+1]
	}
	if sub == "switch" && len(args) == 1 {
		return args[0]
	}
	return ""
}

var createsBranch = regexp.MustCompile(`^-[bBcC]$`)

func gitRemote(args []string) error {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil
	}
	adds := args[0] == "add" && (slices.Contains(args, "origin") || hasOption(args, "--mirror", 3))
	if adds || remoteRefused[args[0]] {
		return errRiskyConfig
	}
	return nil
}

func (g *shellGuard) launched(args []string, level int) error {
	c, err := unwrap(simple{words: append([]string{"launch"}, args...)}, false)
	if err != nil {
		return err
	}
	c.inline = commandLines("git", args)
	return g.command(c, level+1)
}

func refusedGit(sub string, args []string) error {
	switch {
	case gitRefused.MatchString(sub):
		return fmt.Errorf("git %s is not allowed", sub)
	case hasOption(args, "--no-verify", len("--no-v")), sub == "commit" && hasFlag(args, 'n', "mFCctuS"):
		return errHooksStayOn
	case sub == "config":
		return gitConfig(args)
	case sub == "remote":
		return gitRemote(args)
	case refWriters[sub] && slices.ContainsFunc(args, mainBranch.moved.MatchString): // git fetch . HEAD:refs/remotes/origin/main
		return errMainRef
	}
	return loseWork(sub, args)
}

var (
	remoteRefused = set("set-url rename remove rm")
	refWriters    = set("fetch pull push symbolic-ref")
)

func gitConfig(args []string) error {
	if len(args) == 0 || len(args) == 1 && configName.MatchString(args[0]) || configReads[args[0]] {
		return nil
	}
	if configEdits[args[0]] || slices.ContainsFunc(args, changesSettings) {
		return errRiskyConfig
	}
	return nil
}

var (
	configName  = regexp.MustCompile(`^[A-Za-z][\w-]*\.`) // "git config user.name" only shows it
	configReads = set("--get --get-all --list -l get list")
	configEdits = set("edit remove-section rename-section")
)

func changesSettings(a string) bool {
	one := []string{a}
	return riskyConfig.MatchString(a) || hasFlag(one, 'e', "f") || isOption(a, "--edit", 4) || isOption(a, "--remove-section", 5) || isOption(a, "--rename-section", 5)
}

func loseWork(sub string, args []string) error {
	hard := sub == "reset" && hasOption(args, "--hard", 3)
	force := sub == "clean" && (hasFlag(args, 'f', "e") || hasOption(args, "--force", 3))
	if hard || force {
		return fmt.Errorf("git %s with force loses work", sub)
	}
	return nil
}

// gitSubcommand skips git's own options, which come before the subcommand.
func gitSubcommand(args []string) (string, []string, error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return a, args[i+1:], nil
		}
		setting := strings.TrimPrefix(a, "-c")
		if a == "-c" && i+1 < len(args) {
			setting = args[i+1]
		}
		if strings.HasPrefix(a, "--config-env") || riskyConfig.MatchString(setting) {
			return "", nil, errRiskyConfig
		}
		if gitValued[a] {
			i++
		}
	}
	return "", nil, nil
}

// pushValued are push's options that take the next word as their value.
var pushValued = set("-P --prefix -o --push-option --repo --receive-pack --exec")

func (g *shellGuard) push(args []string) error {
	if slices.ContainsFunc(args, refusedPushOption) {
		return errNoForce
	}
	var plain []string
	for i, a := range args {
		if !strings.HasPrefix(a, "-") && (i == 0 || !pushValued[args[i-1]]) {
			plain = append(plain, a)
		}
	}
	refs := []string{"HEAD"}
	if len(plain) > 1 {
		refs = plain[1:] // the first one is the remote
	}
	for _, r := range refs {
		if err := g.refspec(r); err != nil {
			return err
		}
	}
	return nil
}

func refusedPushOption(a string) bool {
	if hasFlag([]string{a}, 'f', "o") || hasFlag([]string{a}, 'd', "o") || strings.HasPrefix(a, "--force") {
		return true
	}
	return slices.ContainsFunc([]string{"--force", "--mirror", "--all", "--branches", "--delete", "--prune"},
		func(o string) bool { return isOption(a, o, 3) })
}

func (g *shellGuard) refspec(r string) error {
	if strings.HasPrefix(r, "+") {
		return errNoForce
	}
	if g.branch != "" {
		r = strings.ReplaceAll(r, ownMark, g.branch) // otherwise its "$" is refused below
	}
	_, to, both := strings.Cut(r, ":")
	if !both {
		to = r
	}
	if !both && (r == "HEAD" || r == "@") {
		to = g.branch
	}
	if to == "" || mainBranch.named.MatchString(to) || strings.ContainsAny(to, "$*") {
		return errPushTarget
	}
	return nil
}

// ---- gh

var (
	ghReads   = map[string]bool{"repo view": true, "repo list": true, "variable list": true, "variable get": true, "gist view": true, "gist list": true}
	ghRefused = set("gist repo secret alias extension ssh-key gpg-key variable")
	ghAPIPath = regexp.MustCompile(`(?i)merge|ruleset|protection|collaborators|graphql`)
	ghMethod  = regexp.MustCompile(`^(?:-[a-zA-GI-WYZ]*X=?|--method=?)(.*)$`)
	ghFilter  = regexp.MustCompile(`^(-q|--jq|-t|--template)$`)
)

// ghPlain skips the options in front of a gh subcommand.
func ghPlain(args []string) []string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		if (args[0] == "-R" || args[0] == "--repo") && len(args) > 1 {
			args = args[1:]
		}
		args = args[1:]
	}
	return args
}

func gh(args []string) error {
	if slices.Contains(args, "--%") { // PowerShell passes the rest unread
		return errUnreadable
	}
	args = ghPlain(args)
	if len(args) == 0 {
		return nil
	}
	sub, rest := args[0], ghPlain(args[1:])
	if len(rest) > 0 && ghReads[sub+" "+rest[0]] {
		return nil
	}
	if strings.Contains(sub, "$") || ghRefused[sub] {
		return fmt.Errorf("gh %s is for the owner only", sub)
	}
	switch sub {
	case "pr":
		return ghPR(rest)
	case "auth":
		return ghAuth(rest)
	case "api":
		return ghAPI(args[1:])
	}
	return nil
}

func ghPR(args []string) error {
	if len(args) > 0 && (args[0] == "merge" || strings.Contains(args[0], "$")) {
		return errors.New("only the owner merges")
	}
	return nil
}

func ghAuth(args []string) error {
	if !slices.Contains(args, "status") || hasFlag(args, 't', "h") || hasOption(args, "--show-token", 3) {
		return errors.New("the GitHub login is the owner's")
	}
	return nil
}

func ghAPI(args []string) error {
	var words []string // without the values of --jq and --template, which are filters
	for i, a := range args {
		if i == 0 || !ghFilter.MatchString(args[i-1]) {
			words = append(words, a)
		}
	}
	if slices.ContainsFunc(words, func(a string) bool { return ghAPIPath.MatchString(a) || strings.Contains(a, "$()") }) {
		return errReadOnlyAPI
	}
	methods := ghMethods(words)
	if slices.ContainsFunc(methods, func(m string) bool { return !strings.EqualFold(m, "GET") }) {
		return errReadOnlyAPI
	}
	if len(methods) == 0 && slices.ContainsFunc(words, sendsData) { // gh sends data with POST unless told otherwise
		return errReadOnlyAPI
	}
	return nil
}

func ghMethods(args []string) []string {
	var out []string
	for i, a := range args {
		m := ghMethod.FindStringSubmatch(a)
		switch {
		case m == nil:
		case m[1] == "" && i+1 < len(args):
			out = append(out, args[i+1])
		default:
			out = append(out, m[1])
		}
	}
	return out
}

func sendsData(a string) bool {
	one := []string{a}
	return hasFlag(one, 'f', "XHqtp") || hasFlag(one, 'F', "XHqtp") || strings.HasPrefix(a, "--field") ||
		strings.HasPrefix(a, "--raw-field") || strings.HasPrefix(a, "--input")
}
