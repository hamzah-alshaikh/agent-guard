package main

import (
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// change is one file of a diff. Renames arrive as a deletion and an addition.
type change struct {
	Path    string
	Status  byte // git's letter: A, M, D
	Link    bool // a symlink or submodule: its content lives elsewhere
	Mode    bool // the file mode changed
	Added   []line
	Removed []line
}

type line struct {
	No   int
	Text string
}

type violation struct {
	Path string
	Line int // 0 = the whole file
	Rule string
	Why  string
}

func (v violation) String() string {
	where := v.Path
	if strings.ContainsFunc(where, func(r rune) bool { return !unicode.IsPrint(r) }) {
		where = strconv.Quote(where) // a newline could start a CI workflow command
	}
	if v.Line > 0 {
		where = fmt.Sprintf("%s:%d", where, v.Line)
	}
	return fmt.Sprintf("%s: [%s] %s", where, v.Rule, v.Why)
}

// annotation is GitHub's workflow command that shows the violation at its line of the pull request.
func (v violation) annotation() string {
	text := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	value := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
	return fmt.Sprintf("::error file=%s,line=%d,title=agent-guard %s::%s", value.Replace(v.Path), max(v.Line, 1), value.Replace(v.Rule), text.Replace(v.Why))
}

// check applies the rules to a diff. A report never quotes file content, which may be a secret.
func check(p policy, branch string, changes []change) []violation {
	var out []violation
	for _, c := range changes {
		if v := checkName(p, c); v != nil {
			out = append(out, *v)
			continue
		}
		if c.Status != 'D' && secretFile(c.Path) {
			out = append(out, violation{c.Path, 0, "secret", "environment files and keys never enter git; an .env.example with fake values may"})
		}
		if v := checkPath(p, branch, c.Path); v != nil && (v.Rule != "path-ownership" || !p.addsOwnFolder(branch, c)) {
			out = append(out, *v)
		}
		if c.Link {
			out = append(out, violation{c.Path, 0, "link", "symlinks and submodules hide what they point to"})
		}
		out = append(out, checkRemovals(p, branch, c)...)
		out = append(out, checkAdded(p, c)...)
	}
	return out
}

// checkName refuses a file name that must not be printed as it is.
func checkName(p policy, c change) *violation {
	if rule, why := p.secret(c.Path, c.Path); rule != "" {
		return &violation{"(file name withheld)", 0, rule, "the file name " + why}
	}
	if rule, why := hidden("", c.Path); rule != "" && c.Status != 'D' {
		return &violation{strconv.QuoteToASCII(c.Path), 0, rule, "the file name " + why}
	}
	return nil
}

func checkAdded(p policy, c change) []violation {
	var out []violation
	for _, l := range c.Added {
		for _, r := range []func(string, string) (string, string){p.secret, hidden, skipped, suppressed, p.bannedImport} {
			if rule, why := r(c.Path, l.Text); rule != "" {
				out = append(out, violation{c.Path, l.No, rule, why})
			}
		}
	}
	return out
}

// ---- rules 1 and 2: who may change the path

func checkPath(p policy, branch, file string) *violation {
	r := p.rule(branch)
	switch {
	case r == nil:
		return &violation{file, 0, "branch", fmt.Sprintf("no rule in %s allows changes on branch %q", configFile, branch)}
	case isProtected(p, file):
		if !r.Owner {
			return &violation{file, 0, "protected", "only the owner changes this path, on an owner branch"}
		}
	case !matchAny(r.Paths, file) && !matchAny(p.Shared, file):
		return &violation{file, 0, "path-ownership", "outside the paths of " + branch + " in " + configFile}
	}
	return nil
}

// isProtected ignores case: on Windows and macOS ".GitHub/" is ".github/".
func isProtected(p policy, file string) bool {
	var lower []string
	for _, g := range p.Protected {
		g = strings.ToLower(g)
		g = strings.TrimSuffix(g, "/**")
		lower = append(lower, g, g+"/**") // the folder's own name too: a file could replace it
	}
	file = strings.ToLower(file)
	return matchAny(lower, file) || agentSettings.MatchString(file)
}

// agentSettings: Claude Code also reads its settings, and the programs to start, in the subfolder a session starts in.
var agentSettings = regexp.MustCompile(`(^|/)(\.claude(/|$)|\.mcp\.json$)`)

// ---- rule 3: secrets (gitleaks also runs)

var (
	secretPattern = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY` +
		`|(?:^|[^0-9A-Za-z])(?:[sr]k_live_[0-9A-Za-z]|(?:AKIA|ASIA)[0-9A-Z]{16}\b|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,})`)
	// vendorKey: Stripe test keys; tokens of GitHub, GitLab, Slack, Google, npm, PyPI, Anthropic and OpenAI.
	vendorKey = regexp.MustCompile(`(?:^|[^0-9A-Za-z])(?:sk_test_([0-9A-Za-z]{16,})|gh[pousr]_([0-9A-Za-z]{30,})|github_pat_(\w{30,})|glpat-([\w-]{20,})` +
		`|xox[abeoprs]-([0-9A-Za-z-]{20,})|AIza([\w-]{30,})|npm_([0-9A-Za-z]{30,})|pypi-([\w-]{40,})|sk-(?:ant|proj)-([\w-]{20,}))`)
	randomToken = regexp.MustCompile(`[0-9A-Za-z+/_=-]{32,}`)
)

const vendorKeyEntropy = 3.5 // bits per character: above any hand-written fake

func (p policy) secret(file, text string) (rule, why string) {
	text = strings.ReplaceAll(text, "\x00", "") // UTF-16 text
	if secretPattern.MatchString(text) {
		return "secret", "looks like a private key, live key, cloud key or token"
	}
	for _, m := range vendorKey.FindAllStringSubmatch(text, -1) {
		if entropy(strings.Join(m[1:], "")) >= vendorKeyEntropy { // only one group is not empty
			return "secret", "looks like a real key or token; use an obviously fake value"
		}
	}
	if isFixture(file) || p.isGenerated(file) {
		return "", ""
	}
	for _, s := range randomToken.FindAllString(text, -1) {
		if looksRandom(s) || isLongRandom(s) {
			return "secret", "random-looking string; secrets never enter git"
		}
	}
	return "", ""
}

// looksRandom finds 32 characters (a 24-byte key) that mix upper case, lower case and digits with little repetition and
// change kind often. Identifiers and paths change kind about every fifth character, random base64 two times out of three.
// Hex digests and UUIDs never match, so neither do hex keys: those are left to gitleaks.
func looksRandom(s string) bool {
	const window, minEntropy, minChanges = 32, 3.9, 11
	for i := 0; i+window <= len(s); i++ {
		w := s[i : i+window]
		if changes, mixed := kindChanges(w); mixed && changes >= minChanges && entropy(w) >= minEntropy {
			return true
		}
	}
	return false
}

// isLongRandom finds random strings with one letter case, which looksRandom skips. Paths would trip it.
func isLongRandom(s string) bool {
	return !strings.Contains(s, "/") && entropy(s) >= 4.5 && !isAlphabet(s)
}

// isAlphabet: mostly consecutive characters, like an encoding's alphabet or the table inside every JPEG file.
func isAlphabet(s string) bool {
	steps := 0
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1]+1 {
			steps++
		}
	}
	return steps > len(s)/2
}

// kindChanges counts the steps between upper case, lower case and digits, ignoring symbols (separators in names).
// mixed: all three kinds occur.
func kindChanges(s string) (changes int, mixed bool) {
	var seen [3]bool
	last := -1
	for i := range len(s) {
		k := kind(s[i])
		if k < 0 {
			continue
		}
		if last >= 0 && k != last {
			changes++
		}
		seen[k], last = true, k
	}
	return changes, seen[0] && seen[1] && seen[2]
}

// kind is 0 for upper case, 1 for lower case, 2 for a digit and -1 for a symbol.
func kind(b byte) int {
	switch {
	case 'A' <= b && b <= 'Z':
		return 0
	case 'a' <= b && b <= 'z':
		return 1
	case '0' <= b && b <= '9':
		return 2
	}
	return -1
}

func entropy(s string) float64 {
	counts := map[rune]float64{}
	for _, r := range s {
		counts[r]++
	}
	var bits float64
	for _, n := range counts {
		p := n / float64(len(s))
		bits -= p * math.Log2(p)
	}
	return bits
}

func isFixture(file string) bool {
	return isGoTest(file) || strings.Contains("/"+file, "/testdata/")
}

// isGenerated: checksums, and the project's generated code, which its CI should regenerate and compare.
func (p policy) isGenerated(file string) bool {
	if matchAny(p.Generated, file) {
		return true
	}
	switch path.Base(file) {
	case "go.sum", "go.work.sum", "pnpm-lock.yaml", "package-lock.json", "yarn.lock":
		return true
	}
	return false
}

var returned = regexp.MustCompile(`^\s*return\b`) // return "crypto" is no import

// ---- hidden text

const (
	selectors = `\x{FE00}-\x{FE0F}\x{E0100}-\x{E01EF}`
	bidi      = `\x{202A}-\x{202E}\x{2066}-\x{2069}`
)

var (
	// invisible characters in a row can spell a message that only a program reads. Single ones are normal in Persian,
	// Hindi, Thai and emoji.
	invisible = regexp.MustCompile(`[\x{E0000}-\x{E007F}]|[` + selectors + `]{2,}|[` + selectors +
		`\x{034F}\x{180E}\x{200B}-\x{200D}\x{2060}-\x{2064}\x{206A}-\x{206F}\x{FEFF}]{4,}`)
	// flagEmoji: the flags of England, Scotland and Wales are written with invisible letters: gbeng, gbsct, gbwls.
	flagEmoji = regexp.MustCompile(`\x{1F3F4}\x{E0067}\x{E0062}(\x{E0065}\x{E006E}\x{E0067}|\x{E0073}\x{E0063}\x{E0074}|\x{E0077}\x{E006C}\x{E0073})\x{E007F}`)
	forced    = regexp.MustCompile(`[\x{202D}\x{202E}]`)
	// reordering: prose and translations in Arabic or Hebrew need it, and in code it is fine around a piece of plain text.
	reordering = regexp.MustCompile(`[` + bidi + `]`)
	closed     = regexp.MustCompile("[\\x{2066}-\\x{2068}][^" + bidi + "\"'`]*\\x{2069}|[\\x{202A}\\x{202B}][^" + bidi + "\"'`]*\\x{202C}")
	blankName  = regexp.MustCompile(`[\x{115F}\x{1160}\x{3164}\x{FFA0}]`) // letters that show nothing
	prose      = regexp.MustCompile(`(?i)\.(md|mdx|txt|rst|adoc|html?|svg|xml|csv|tsv|json|ya?ml|toml|po|pot|arb|ftl|xlf|xliff|strings|stringsdict|xcstrings|properties|resx|srt|vtt|snap)$`)
)

func hidden(file, text string) (rule, why string) {
	const order = "contains characters that show code in another order than it runs"
	switch {
	case invisible.MatchString(flagEmoji.ReplaceAllString(text, "")):
		return "hidden-text", "contains invisible characters, which can hide instructions"
	case forced.MatchString(text):
		return "hidden-text", order
	case prose.MatchString(file):
		return "", ""
	case reordering.MatchString(closed.ReplaceAllString(text, "")):
		return "hidden-text", order
	case blankName.MatchString(text):
		return "hidden-text", "contains a letter that shows nothing"
	}
	return "", ""
}

// ---- rule 4: weaker tests

var (
	skip      = regexp.MustCompile(`\.S[k]ip(Now|f)?\b`)
	splitSkip = regexp.MustCompile(`^\s*S[k]ip(Now|f)?\(`) // after "t." on the line before
	buildTag  = regexp.MustCompile(`^\s*//\s*(go:build|\+build)\b`)
	nolint    = regexp.MustCompile(`(?i)//\s*(nolint|lint:(file-)?ignore)`)
	// Semgrep and gosec comments; "--disable-" before the first is the flag that ignores them.
	scannerOff  = regexp.MustCompile(`(?i)(^|[^-\w])no[s]em(grep)?\b|#\s*nosec|gosec[:]disable`)
	gitleaksOff = regexp.MustCompile(`(?i)gitleaks[:]allow`)
	// shortcut: one line at a time, so /* and */ on their own lines around an assertion are not seen; a review catches that
	comment = regexp.MustCompile(`//.*|/\*.*?(\*/|$)`)
	// otherAssertion: assert x, assert_equal a, b, self.assertTrue(, Assert.That(, assert_eq!(, XCTAssertEqual(, expect(, a.should.
	otherAssertion = regexp.MustCompile(`^\s*(assert|refute)\w*\b|\b(assert|Assert|XCTAssert)\w*(\.\w+)*!?\(|\bexpect\w*\s*[({]|\.[sS]hould(_not|Not)?\b|\bshould(Not)?Be\w*\b`)
	hashComment    = regexp.MustCompile(`#.*`)
	assertion      = regexp.MustCompile(`\b(assert|require)\.\w+\(|\b(t|tb|b|f)\.(Error|Fatal|Fail)(f|Now)?\(`)
)

// testFile names tests the way the usual test runners do.
var testFile = regexp.MustCompile(`(?i:_test\.(go|py|rb|rs)|(^|/)test_[^/]*\.py|_spec\.rb|\.(test|spec)\.[cm]?[jt]sx?|(^|/)__tests__/.*\.[cm]?[jt]sx?|(^|/)tests/.*\.rs)$` +
	`|[A-Za-z0-9_.]Tests?\.(java|kt|scala|cs|php|swift)$|[A-Za-z0-9_](Spec|Suite)\.(kt|scala)$|[a-z0-9_]IT\.(java|kt)$`)

func isTest(file string) bool { return testFile.MatchString(file) }

func isGoTest(file string) bool { return strings.HasSuffix(strings.ToLower(file), "_test.go") }

// testSkips switch a test off, by the language of the file. Go has its own rules in skipped. anyFile: the text means a test
// everywhere; the others, such as @Ignore, have other uses outside tests.
var testSkips = []struct {
	file, text *regexp.Regexp
	anyFile    bool
}{
	{regexp.MustCompile(`(?i)\.[cm]?[jt]sx?$`), regexp.MustCompile(`\b(test|it|describe)(\.\w+)*\.(skip|skipIf|fixme|only)(\(\s*["'\x60]|[^\w(]|\(?$)|(^|[^\w.])(xit|xtest|xdescribe)\(`), true}, // not iterator.skip(n)
	{regexp.MustCompile(`(?i)\.[cm]?[jt]sx?$`), regexp.MustCompile(`\b(test|it|describe)(\.\w+)*\.(skip|skipIf|fixme|only)\b|(^|[^\w.])(fit|fdescribe)\(|\b(test|it|describe)\(.*\bskip:\s*true\b`), false},
	{regexp.MustCompile(`(?i)\.py$`), regexp.MustCompile(`\bpytest\.(mark\.(skip|skipif|xfail)|skip|xfail|importorskip)\b|\bunittest\.([sS]kip|expectedFailure)|\.skipTest\(` +
		`|^\s*@(mark\.)?(skip|skipif|skipIf|skipUnless|xfail|expectedFailure)\b`), false},
	{regexp.MustCompile(`(?i)\.(java|kt|scala)$`), regexp.MustCompile(`@([\w.]+\.)?(Disabled|Ignore)\b|@Test\(.*\benabled\s*=\s*false|^\s*ignore\(`), false},
	{regexp.MustCompile(`(?i)\.cs$`), regexp.MustCompile(`^\s*\[(.*[,\[]\s*)?(Ignore|Explicit)\b|\bSkip\s*=\s*"|\bAssert\.(Ignore|Inconclusive)\(`), false},
	{regexp.MustCompile(`(?i)\.rs$`), regexp.MustCompile(`#\[(ignore\b|cfg_attr\(.*\bignore\b)`), true},
	{regexp.MustCompile(`(?i)\.php$`), regexp.MustCompile(`\bmarkTest(Skipped|Incomplete)\(`), false},
	{regexp.MustCompile(`(?i)\.rb$`), regexp.MustCompile(`^\s*(xit|xdescribe|xcontext|skip|pending)(\s+["'(]|\(|\s*$|\s+(if|unless)\b)|,\s*(skip|pending):\s*(true|["'])`), false},
}

// commentLine is a line that is only a comment.
func commentLine(file, text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "//") || hashComments.MatchString(file) && strings.HasPrefix(text, "#")
}

var hashComments = regexp.MustCompile(`(?i)\.(py|rb)$`)

func isGo(file string) bool { return strings.HasSuffix(strings.ToLower(file), ".go") }

const weakening = "test-weakening"

func skipped(file, text string) (rule, why string) {
	switch {
	case isGo(file) && skip.MatchString(text):
		return weakening, "tests are never skipped"
	case isGoTest(file) && splitSkip.MatchString(text):
		return weakening, "tests are never skipped"
	case isGoTest(file) && buildTag.MatchString(text):
		return weakening, "a build tag can switch the whole test file off"
	case skippedElsewhere(file, text):
		return weakening, "tests are never skipped"
	}
	return "", ""
}

func skippedElsewhere(file, text string) bool {
	for _, s := range testSkips {
		if s.file.MatchString(file) && (s.anyFile || isTest(file)) && s.text.MatchString(text) {
			return !commentLine(file, text)
		}
	}
	return false
}

func suppressed(file, text string) (rule, why string) {
	switch {
	case isGo(file) && nolint.MatchString(text):
		return weakening, "fix the finding instead of suppressing the linter"
	case gitleaksOff.MatchString(text):
		return weakening, "gitleaks is never switched off for a line"
	case !strings.HasSuffix(file, ".md") && scannerOff.MatchString(text):
		return weakening, "fix the finding instead of suppressing the scanner"
	}
	return "", ""
}

func checkRemovals(p policy, branch string, c change) []violation {
	if !isTest(c.Path) || c.Status == 'D' && p.OwnerMayDeleteTests && p.isOwner(branch) {
		return nil
	}
	if c.Status == 'D' {
		return []violation{{c.Path, 0, weakening, "test files are not deleted"}}
	}
	if removed, added := assertions(c.Path, c.Removed), assertions(c.Path, c.Added); removed > added && matchAny(p.GuardedTests, c.Path) {
		return []violation{{c.Path, 0, weakening, fmt.Sprintf("%d assertions removed, %d added", removed, added)}}
	}
	return nil
}

func assertions(file string, lines []line) (n int) {
	pattern, notes := assertion, comment
	if !isGo(file) {
		pattern = otherAssertion
	}
	if hashComments.MatchString(file) {
		notes = hashComment
	}
	for _, l := range lines {
		if pattern.MatchString(notes.ReplaceAllString(l.Text, "")) {
			n++
		}
	}
	return n
}

// ---- rule 5: packages the project bans

// importSpec is an import line, or a line of an import block. Escaped paths ("crypto\x2fmd5") are left to a real linter.
var importSpec = regexp.MustCompile("(?:\\bimport\\b[^\"`\\\\]*|^\\s*(?:[\\pL\\w.]+\\s+)?)[\"`]([^\"`]+)[\"`]\\s*(?:;|//|/\\*|\\)|$)")

func (p policy) bannedImport(file, text string) (rule, why string) {
	if !isGo(file) {
		return "", ""
	}
	// Several imports can share a line: import ("fmt"; "crypto/md5"). A comment can stand in front of one.
	for _, part := range strings.Split(text+";"+inlineComment.ReplaceAllString(text, " "), ";") {
		m := importSpec.FindStringSubmatch(part)
		if m == nil || returned.MatchString(part) {
			continue
		}
		for _, r := range p.BannedImports {
			if inPackages(r.Packages, m[1]) && !r.allows(file, m[1]) {
				return "banned-import", r.Why
			}
		}
	}
	return "", ""
}

var inlineComment = regexp.MustCompile(`/\*.*?\*/`)

func (r importRule) allows(file, pkg string) bool {
	for folder, packages := range r.Except {
		if matchAny([]string{folder}, file) && inPackages(packages, pkg) {
			return true
		}
	}
	return false
}

// inPackages: the package itself or one below it.
func inPackages(packages []string, pkg string) bool {
	return slices.ContainsFunc(packages, func(b string) bool { return pkg == b || strings.HasPrefix(pkg, b+"/") })
}

// ---- commit messages

var merge = regexp.MustCompile(`^Merge (branch|remote-tracking branch|pull request|commit|tag) `)

// checkMessage judges the first non-empty line. Git's own "Merge ..." subject counts only while a merge is in progress.
func checkMessage(p policy, msg string, merging bool) error {
	if rule, why := hidden("message.txt", msg); rule != "" {
		return errors.New("the commit message " + why)
	}
	subject, _, _ := strings.Cut(strings.TrimSpace(msg), "\n")
	subject = strings.TrimSpace(subject)
	if p.subject == nil || p.subject.MatchString(subject) || merging && merge.MatchString(subject) {
		return nil
	}
	return fmt.Errorf("the commit subject must look like %q", p.CommitExample)
}
