package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// configFile holds a project's rules. It is read from the main branch on origin, never from the branch or the folder: a branch that
// edits it is still judged by the reviewed copy.
const configFile = ".agent-guard.yaml"

// policy is configFile. README.md explains every key.
type policy struct {
	Protected       []string     `yaml:"protected"`
	ScannerSettings []string     `yaml:"scanner_settings"`
	Shared          []string     `yaml:"shared"`
	Issue           string       `yaml:"issue"`
	Branches        []branchRule `yaml:"branches"`
	Generated       []string     `yaml:"generated"`
	GuardedTests    []string     `yaml:"guarded_tests"`
	BannedImports   []importRule `yaml:"banned_imports"`

	OwnerMayDeleteTests bool `yaml:"owner_may_delete_tests"`

	CommitSubject string `yaml:"commit_subject"`
	CommitExample string `yaml:"commit_example"`

	subject *regexp.Regexp
}

type branchRule struct {
	Match     string   `yaml:"match"`
	Paths     []string `yaml:"paths"`
	Owner     bool     `yaml:"owner"`
	GoWorkUse bool     `yaml:"go_work_use"`

	name *regexp.Regexp
}

type importRule struct {
	Packages []string            `yaml:"packages"`
	Except   map[string][]string `yaml:"except"` // folder/** -> packages allowed there
	Why      string              `yaml:"why"`
}

// alwaysProtected: whoever changes these can switch the guard off.
var alwaysProtected = append([]string{configFile, ".claude/**", ".github/**", ".husky/**", ".pre-commit-config.yaml"}, lefthookFiles()...)

// lefthookFiles are all names lefthook reads; a "-local" file overrides the reviewed one.
func lefthookFiles() []string {
	var out []string
	for _, name := range []string{"lefthook", ".lefthook", ".config/lefthook"} {
		for _, ext := range []string{".yml", ".yaml", ".toml", ".json", ".jsonc"} {
			out = append(out, name+ext, name+"-local"+ext)
		}
	}
	return out
}

// readPolicy uses cat-file: "git show" would run a text converter that the branch's .gitattributes can name.
func readPolicy(ctx context.Context, dir string) (policy, error) {
	text, err := git(ctx, "-C", dir, "cat-file", "blob", mainBranch.ref+":"+configFile)
	if err != nil {
		return policy{}, fmt.Errorf("no readable %s on origin/%s, so nothing is allowed (\"agent-guard doctor\" helps): %w", configFile, mainBranch.name, err)
	}
	return parsePolicy([]byte(text))
}

func parsePolicy(b []byte) (policy, error) {
	var p policy
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("%s: %w", configFile, err)
	}
	if err := d.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return p, fmt.Errorf("%s: more than one YAML document", configFile)
	}
	for _, g := range slices.Concat(alwaysProtected, p.ScannerSettings) {
		if !slices.Contains(p.Protected, g) {
			p.Protected = append(p.Protected, g)
		}
	}
	if err := errors.Join(p.compile(), p.validate()); err != nil {
		return p, fmt.Errorf("%s: %w", configFile, err)
	}
	return p, nil
}

func (p *policy) compile() error {
	if len(p.Branches) == 0 {
		return errors.New("no branches")
	}
	for i := range p.Branches {
		b := &p.Branches[i]
		if b.Match == "" || len(b.Paths) == 0 && !b.Owner {
			return fmt.Errorf("branch rule %d needs match and paths", i+1)
		}
		var err error
		if b.name, err = p.pattern(b.Match); err != nil {
			return err
		}
		if err := b.checkOwner(); err != nil {
			return err
		}
	}
	if p.CommitSubject == "" {
		return nil
	}
	var err error
	p.subject, err = p.pattern(p.CommitSubject)
	return err
}

func (b *branchRule) checkOwner() error {
	if b.Owner && (b.name.MatchString("any-name") || b.name.MatchString("any-name/at-all")) {
		return fmt.Errorf("%q would make every branch an owner branch", b.Match)
	}
	return nil
}

// pattern compiles a regular expression that must fit the whole text.
func (p *policy) pattern(s string) (*regexp.Regexp, error) {
	if p.Issue == "" && strings.Contains(s, "{issue}") {
		return nil, errors.New("{issue} is used, but issue is missing")
	}
	return regexp.Compile("^(?:" + strings.ReplaceAll(s, "{issue}", "(?:"+p.Issue+")") + ")$")
}

func (p *policy) validate() error {
	globs := slices.Concat(p.Protected, p.Shared, p.Generated, p.GuardedTests)
	for _, b := range p.Branches {
		// "**", the whole repository, makes sense only here
		globs = append(globs, slices.DeleteFunc(slices.Clone(b.Paths), func(g string) bool { return g == "**" })...)
	}
	for _, r := range p.BannedImports {
		if len(r.Packages) == 0 || r.Why == "" {
			return errors.New("banned_imports needs packages and why")
		}
		for g := range r.Except {
			globs = append(globs, g)
		}
	}
	for _, g := range globs {
		if dir := strings.TrimSuffix(g, "/**"); !cleanPath(dir) || strings.ContainsAny(dir, "*?[") {
			return fmt.Errorf("%q must be a file or dir/**", g)
		}
	}
	return nil
}

// rule returns the first rule for the branch, nil = none. The main branch never has one: it changes through pull requests only.
func (p *policy) rule(branch string) *branchRule {
	if branch == mainBranch.name || branch == "" { // "" = no branch checked out
		return nil
	}
	i := slices.IndexFunc(p.Branches, func(b branchRule) bool { return b.name.MatchString(branch) })
	if i < 0 {
		return nil
	}
	return &p.Branches[i]
}

func (p *policy) isOwner(branch string) bool {
	r := p.rule(branch)
	return r != nil && r.Owner
}

// ownUse is one whole line of go.work, as "go work use" writes it. No other text fits, above all no "=>" of a replace.
var ownUse = regexp.MustCompile(`^(?:\t|use )\./([A-Za-z0-9._/-]+)$`)

// addsOwnFolder: with go_work_use, a branch adds use lines for its own folders to go.work and changes nothing else in it.
// A new Go module needs that line in the pull request that creates its folder.
func (p *policy) addsOwnFolder(branch string, c change) bool {
	r := p.rule(branch)
	if r == nil || !r.GoWorkUse || c.Path != "go.work" || c.Status != 'M' || c.Mode || len(c.Added) == 0 || len(c.Removed) > 0 {
		return false
	}
	return !slices.ContainsFunc(c.Added, func(l line) bool {
		use := ownUse.FindStringSubmatch(l.Text)
		return use == nil || !slices.Contains(r.Paths, use[1]+"/**")
	})
}

// matchAny reports whether a clean, relative path is one of the files or inside one of the dir/** folders.
func matchAny(globs []string, p string) bool {
	if !cleanPath(p) {
		return false
	}
	for _, g := range globs {
		if dir, isDir := strings.CutSuffix(g, "**"); p == g || isDir && strings.HasPrefix(p, dir) {
			return true
		}
	}
	return false
}

// aliased matches names Windows opens as another file: "x." and "x " as "x", "AGENT-~1" as its long name, "x:stream".
var aliased = regexp.MustCompile(`[. ](/|$)|:|~\d`)

func cleanPath(p string) bool {
	return p != "" && p != "." && path.Clean(p) == p && !path.IsAbs(p) && p != ".." && !strings.HasPrefix(p, "../") &&
		!strings.Contains(p, `\`) && !aliased.MatchString(p)
}
