package main

import (
	"errors"
	"regexp"
	"strings"
)

// simple is one command as written: its words and the files it redirects to or from.
type simple struct {
	words []string
	files []string
	math  bool // inside ((...)): variables there are numbers, not programs
}

// script is what a shell line would run: every command, also those inside $(...), `...` and (...), in order.
type script struct {
	commands []simple
	bodies   []string // here-documents and here-strings
}

var errUnreadable = errors.New("the command cannot be read safely; write it more simply")

// maxDepth limits nested substitutions, so no input can exhaust the stack.
const maxDepth = 50

// maxWords keeps the check short.
const maxWords = 20000

// reader splits Bash or PowerShell text the way the shell does. It does not expand variables: a word keeps its "$",
// and a substitution becomes "$()". Text it cannot follow is an error, which the caller treats as "not allowed".
type reader struct {
	src        string
	pos        int
	powershell bool
	depth      int
	arithmetic int // inside ((...)), where << is a shift and not a here-document
	ticks      int // inside `...`
	pending    []heredoc
	out        *script
}

type heredoc struct {
	end    string
	tabs   bool // <<- ignores leading tabs
	quoted bool // no substitutions inside
}

// powershellQuotes: PowerShell reads typographic quotes and dashes like the plain ones.
var powershellQuotes = strings.NewReplacer("‘", "'", "’", "'", "‚", "'", "‛", "'", "“", `"`, "”", `"`, "„", `"`, "–", "-", "—", "-", "―", "-")

func readScript(text string, powershell bool) (script, error) {
	var s script
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if powershell {
		text = powershellQuotes.Replace(text)
	}
	if strings.ContainsAny(text, braceOpen+braceComma+braceClose+ownMark[:1]) {
		return s, errUnreadable
	}
	r := reader{src: text, powershell: powershell, out: &s}
	if err := r.list(0); err != nil {
		return script{}, err
	}
	words := 0
	for _, c := range s.commands {
		words += len(c.words)
	}
	if len(r.pending) > 0 || words > maxWords {
		return script{}, errUnreadable
	}
	return s, nil
}

func (r *reader) peek(s string) bool { return strings.HasPrefix(r.src[r.pos:], s) }

// at reports whether the next character is one of chars.
func (r *reader) at(chars string) bool {
	return r.pos < len(r.src) && strings.IndexByte(chars, r.src[r.pos]) >= 0
}

// skip moves past any of chars and returns them.
func (r *reader) skip(chars string) string {
	rest := r.src[r.pos:]
	run := rest[:len(rest)-len(strings.TrimLeft(rest, chars))]
	r.pos += len(run)
	return run
}

// list reads commands up to the closing character (0 = the end of the text).
func (r *reader) list(end byte) error {
	if r.depth++; r.depth > maxDepth {
		return errUnreadable
	}
	defer func() { r.depth-- }()
	for closed := false; !closed; {
		if r.pos == len(r.src) {
			if end != 0 {
				return errUnreadable
			}
			return nil
		}
		var err error
		if closed, err = r.command(end); err != nil {
			return err
		}
	}
	return nil
}

// command reads one command and the separator behind it. closed: that was the end of the list.
func (r *reader) command(end byte) (closed bool, err error) {
	c := simple{math: r.arithmetic > 0}
	defer func() {
		if len(c.words)+len(c.files) > 0 {
			r.out.commands = append(r.out.commands, c)
		}
	}()
	for r.pos < len(r.src) {
		if end != 0 && r.src[r.pos] == end {
			r.pos++
			return true, nil
		}
		if r.atSeparator(len(c.words) == 0) {
			return false, r.separator()
		}
		if err := r.next(&c, end); err != nil {
			return false, err
		}
		if end != 0 && len(c.words) == 1 && c.words[0] == "case" {
			return false, errUnreadable // "case x in x)" would close the list too early
		}
	}
	return false, nil
}

// atSeparator: a brace separates only when it stands alone, not inside a word such as docs/{a,b}.
func (r *reader) atSeparator(first bool) bool {
	switch {
	case r.at("{}"):
		return r.powershell || r.pos+1 == len(r.src) || strings.IndexByte(" \t\n;|&)", r.src[r.pos+1]) >= 0
	case r.at("&"):
		return !r.peek("&>") && (!r.powershell || !first) // PowerShell's "& program" calls it
	}
	return r.at("\n;|)")
}

func (r *reader) separator() error {
	c := r.src[r.pos : r.pos+1]
	if c == "\n" {
		r.pos++
		return r.heredocs()
	}
	r.skip(c)
	return nil
}

// group reads (...). The "(" is the next character.
func (r *reader) group() error {
	r.pos++
	if r.at("(") {
		r.arithmetic++
		defer func() { r.arithmetic-- }()
	}
	return r.list(')')
}

// next reads a blank, a comment, a group, a redirection or a word into c.
func (r *reader) next(c *simple, end byte) error {
	switch {
	case r.at(" \t\r"):
		r.pos++
	case r.powershell && r.peek("<#"):
		return r.cut("#>")
	case r.at("#"):
		l, _, _ := strings.Cut(r.src[r.pos:], "\n")
		r.pos += len(l)
	case r.at("("):
		if len(c.words) > 0 {
			c.words = append(c.words, "$()") // an argument, or the list of <(...)
		}
		return r.group()
	case r.powershell && r.at("&"):
		r.pos++
		c.words = append(c.words, "&")
	case r.at("<>&"):
		return r.redirection(c, end)
	default:
		return r.argument(c, end)
	}
	return nil
}

func (r *reader) cut(end string) error {
	i := strings.Index(r.src[r.pos:], end)
	if i < 0 {
		return errUnreadable
	}
	r.pos += i + len(end)
	return nil
}

func (r *reader) argument(c *simple, end byte) error {
	words, err := r.word(end)
	// "2>file": the number belongs to the redirection, not to the command
	if len(words) != 1 || !r.at("<>") || strings.Trim(words[0], "0123456789") != "" {
		c.words = append(c.words, words...)
	}
	return err
}

func (r *reader) redirection(c *simple, end byte) error {
	op := r.skip("<>&|")
	here := op == "<<" && !r.powershell && r.arithmetic == 0
	tabs := here && r.at("-")
	if tabs {
		r.pos++
	}
	r.skip(" \t")
	if r.pos == len(r.src) || r.at("(\n;)") {
		return nil // <(...) is read as a group next
	}
	start := r.pos
	words, err := r.word(end)
	switch {
	case here:
		r.pending = append(r.pending, heredoc{strings.Join(words, ""), tabs, strings.ContainsAny(r.src[start:r.pos], `'"\`)})
	case op == "<<<":
		r.out.bodies = append(r.out.bodies, words...)
	default:
		c.files = append(c.files, words...)
	}
	return err
}

// heredocs reads the bodies announced on the line that just ended.
func (r *reader) heredocs() error {
	pending := r.pending
	r.pending = nil
	for _, h := range pending {
		body, err := r.body(h)
		if err != nil {
			return err
		}
		r.out.bodies = append(r.out.bodies, body)
		if h.quoted {
			continue
		}
		inner := reader{src: body, depth: r.depth, out: r.out}
		if _, err := inner.quoted(0); err != nil {
			return err
		}
	}
	return nil
}

func (r *reader) body(h heredoc) (string, error) {
	var b strings.Builder
	for r.pos < len(r.src) {
		l, _, _ := strings.Cut(r.src[r.pos:], "\n")
		r.pos = min(r.pos+len(l)+1, len(r.src))
		if h.tabs {
			l = strings.TrimLeft(l, "\t")
		}
		if l == h.end {
			return b.String(), nil
		}
		b.WriteString(l + "\n")
	}
	return "", errUnreadable
}

// ---- words

// Unquoted braces and commas of a word, until expand turns them into several words.
const braceOpen, braceComma, braceClose = "\x01", "\x02", "\x03"

var braceMarks = map[byte]string{'{': braceOpen, ',': braceComma, '}': braceClose}

// word reads one word; docs/{a,b} gives two.
func (r *reader) word(end byte) ([]string, error) {
	var b strings.Builder
	for !r.wordEnds(end, b.Len() == 0) {
		c := r.src[r.pos]
		if mark := braceMarks[c]; mark != "" && !r.powershell {
			b.WriteString(mark)
			r.pos++
			continue
		}
		part, err := r.part(c)
		if err != nil {
			return nil, err
		}
		b.WriteString(part)
	}
	return expand(b.String())
}

func (r *reader) wordEnds(end byte, first bool) bool {
	if r.pos == len(r.src) || r.at(" \t\r\n;|&()<>") || end != 0 && r.src[r.pos] == end {
		return true
	}
	return r.powershell && !first && r.at("{}")
}

var (
	literalBraces = strings.NewReplacer(braceOpen, "{", braceComma, ",", braceClose, "}")
	numbers       = regexp.MustCompile(braceOpen + `(-?\d+\.\.-?\d+)` + braceClose) // {1..5} spells no name
)

// expand does Bash's brace expansion, innermost braces first. Its size is limited: a few braces can mean millions of words.
func expand(s string) ([]string, error) {
	const maxExpanded, maxBytes = 2000, 1 << 20
	var done []string
	bytes := 0
	for todo := []string{numbers.ReplaceAllString(s, "{$1}")}; len(todo) > 0; {
		w := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		parts, err := splitBraces(w)
		if err != nil {
			return nil, err
		}
		if parts == nil {
			done = append(done, literalBraces.Replace(w))
			continue
		}
		for i := len(parts) - 1; i >= 0; i-- {
			todo = append(todo, parts[i])
			bytes += len(parts[i])
		}
		if len(todo)+len(done) > maxExpanded || bytes > maxBytes {
			return nil, errUnreadable
		}
	}
	return done, nil
}

// splitBraces expands the first innermost pair. nil: there is none.
func splitBraces(w string) ([]string, error) {
	end := strings.Index(w, braceClose)
	if end < 0 {
		return nil, nil
	}
	before, after := w[:end], w[end+1:]
	start := strings.LastIndex(before, braceOpen)
	if start < 0 {
		return []string{before + "}" + after}, nil
	}
	before, inner := before[:start], before[start+1:]
	parts := strings.Split(inner, braceComma)
	if len(parts) == 1 {
		if strings.Contains(inner, "..") {
			return nil, errUnreadable // {a..z} can spell any letter
		}
		return []string{before + "{" + inner + "}" + after}, nil
	}
	for i, p := range parts {
		parts[i] = before + p + after
	}
	return parts, nil
}

// part reads one quoted string, escape, substitution or plain character of a word.
func (r *reader) part(c byte) (string, error) {
	switch {
	case r.powershell && (r.peek("@'\n") || r.peek("@\"\n")):
		return r.hereString()
	case c == '\'':
		return r.single()
	case c == '"':
		r.pos++
		return r.quoted('"')
	case r.peek("$'") && !r.powershell:
		return r.ansi()
	case r.peek("${"):
		return r.parameter(false)
	}
	return r.special(c)
}

// ownMark stands for the current branch. It holds a "$", so whatever does not know it treats it as a variable.
const ownMark = "\x05$"

// ownBranch is how people name the branch they are on.
var ownBranch = regexp.MustCompile(`^\$\(git (branch --show-current|rev-parse --abbrev-ref HEAD)\)`)

// special reads an escape, a substitution or one plain character, inside or outside double quotes.
func (r *reader) special(c byte) (string, error) {
	if own := ownBranch.FindString(r.src[r.pos:]); own != "" {
		r.pos += len(own)
		return ownMark, nil
	}
	if r.peek("$(") {
		r.pos++
		return "$()", r.group()
	}
	if r.powershell {
		if c == '`' {
			return r.escaped()
		}
	} else if text, found, err := r.bashOnly(c); found {
		return text, err
	}
	r.pos++
	return string([]byte{c}), nil
}

func (r *reader) bashOnly(c byte) (text string, found bool, err error) {
	switch {
	case r.peek("$["), r.ticks > 0 && r.peek("\\`"):
		return "", true, errUnreadable // old forms of $((...)) and of a nested $(...)
	case c == '`':
		r.pos++
		r.ticks++
		defer func() { r.ticks-- }()
		return "$()", true, r.list('`')
	case c == '\\':
		text, err = r.escaped()
		return text, true, err
	}
	return "", false, nil
}

// escaped reads an escape sign and its character. An escaped line end joins two lines.
func (r *reader) escaped() (string, error) {
	if r.pos += 2; r.pos > len(r.src) {
		return "", errUnreadable
	}
	return strings.TrimSuffix(r.src[r.pos-1:r.pos], "\n"), nil
}

// parameter reads ${...}, which may hold blanks, "#" and more substitutions.
func (r *reader) parameter(inQuotes bool) (string, error) {
	if r.depth++; r.depth > maxDepth {
		return "", errUnreadable
	}
	defer func() { r.depth-- }()
	var b strings.Builder
	b.WriteString("${")
	r.pos += 2
	for r.pos < len(r.src) {
		c := r.src[r.pos]
		if c == '}' {
			r.pos++
			return b.String() + "}", nil
		}
		read := r.part
		if inQuotes && c == '\'' {
			read = r.special
		}
		part, err := read(c)
		if err != nil {
			return "", err
		}
		b.WriteString(part)
	}
	return "", errUnreadable
}

func (r *reader) single() (string, error) {
	text, _, ok := strings.Cut(r.src[r.pos+1:], "'")
	if !ok {
		return "", errUnreadable
	}
	r.pos += len(text) + 2
	return text, nil
}

// quoted reads up to the closing double quote, or to the end of the text for a here-document (end 0).
func (r *reader) quoted(end byte) (string, error) {
	var b strings.Builder
	for r.pos < len(r.src) {
		c := r.src[r.pos]
		if end != 0 && c == end {
			r.pos++
			return b.String(), nil
		}
		part, err := r.inQuotes(c)
		if err != nil {
			return "", err
		}
		b.WriteString(part)
	}
	if end != 0 {
		return "", errUnreadable
	}
	return b.String(), nil
}

func (r *reader) inQuotes(c byte) (string, error) {
	// Inside double quotes Bash keeps a backslash that escapes nothing: "docs\rules".
	if c == '\\' && !r.powershell && (r.pos+1 == len(r.src) || strings.IndexByte("$`\"\\\n", r.src[r.pos+1]) < 0) {
		r.pos++
		return `\`, nil
	}
	if r.peek("${") {
		return r.parameter(true)
	}
	return r.special(c)
}

// ansiEscapes are the escapes of $'...' that cannot spell a name: line end, tab and the start of a color.
var ansiEscapes = strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\x1b`, "\x1b", `\033`, "\x1b", `\e`, "\x1b", `\r`, "\r")

// ansi reads $'...'. Escapes that could spell any character are refused.
func (r *reader) ansi() (string, error) {
	r.pos++
	text, err := r.single()
	text = ansiEscapes.Replace(text)
	if err != nil || strings.Contains(text, `\`) {
		return "", errUnreadable
	}
	return text, nil
}

// hereString reads PowerShell's @'...'@ and @"..."@, whose closing mark starts a line.
func (r *reader) hereString() (string, error) {
	quote := r.src[r.pos+1 : r.pos+2]
	text, _, ok := strings.Cut(r.src[r.pos+2:], "\n"+quote+"@")
	if !ok {
		return "", errUnreadable
	}
	r.pos += 2 + len(text) + 3
	if quote == "'" {
		return text, nil
	}
	inner := reader{src: text, powershell: true, depth: r.depth, out: r.out}
	return inner.quoted(0)
}
