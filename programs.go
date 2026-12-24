package main

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// ---- options

// isOption matches a long option and its abbreviations of at least atLeast characters, with or without "=value".
func isOption(a, option string, atLeast int) bool {
	a, _, _ = strings.Cut(a, "=")
	return len(a) >= atLeast && strings.HasPrefix(option, a)
}

func hasOption(args []string, option string, atLeast int) bool {
	return slices.ContainsFunc(args, func(a string) bool { return isOption(a, option, atLeast) })
}

// hasFlag finds a one-letter option, also in a cluster such as -am. Letters in valued take the rest as their value.
func hasFlag(args []string, flag byte, valued string) bool {
	for _, a := range args {
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		for i := 1; i < len(a); i++ {
			if a[i] == flag {
				return true
			}
			if strings.IndexByte(valued, a[i]) >= 0 {
				break
			}
		}
	}
	return false
}

// hasParameter finds a PowerShell parameter, which may be shortened: -Recurse, -rec, -Force:$true.
func hasParameter(args []string, name string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		a, _, _ = strings.Cut(strings.ToLower(a), ":")
		return len(a) > 1 && strings.HasPrefix(name, a)
	})
}

// ---- rm

func isRecursive(args []string) bool {
	return hasFlag(args, 'r', "") || hasFlag(args, 'R', "") || hasFlag(args, 'a', "") || hasOption(args, "--recursive", 3)
}

func remove(c command) error {
	recursive := hasFlag(c.args, 'r', "") || hasFlag(c.args, 'R', "") || hasOption(c.args, "--recursive", 3)
	force := hasFlag(c.args, 'f', "") || hasOption(c.args, "--force", 3)
	if c.powershell {
		recursive, force = hasParameter(c.args, "-recurse"), hasParameter(c.args, "-force")
	}
	everything := slices.ContainsFunc(c.args, func(a string) bool { return strings.EqualFold(a, "/s") }) // cmd's rd and del
	if recursive && force || everything {
		return errors.New("no recursive forced deletion; without the force option it is allowed")
	}
	return nil
}

// ---- curl

var (
	errNotLocal = errors.New("downloads and uploads only to localhost")

	localURL = regexp.MustCompile(`^(https?://)?(localhost|127\.0\.0\.1|\[::1\])(:[\w$]+)?([/?#]|$)`)
	// takesValue: options whose next word is a value and not another URL.
	takesValue = regexp.MustCompile(`^(-[^-oHdXuAbcFTwmeE]*[oHdXuAbcFTwmeE]|--(output|header|data|data-raw|data-binary|data-urlencode|json|request|user|` +
		`user-agent|cookie|cookie-jar|form|upload-file|write-out|max-time|connect-timeout|retry|retry-delay|cacert|cert|key)|` +
		`(?i:-(method|headers|body|contenttype|outfile|timeoutsec)))$`)
	// redirects: options that send the request to another place than the URL says.
	redirects = regexp.MustCompile(`^--(proxy|preproxy|socks|resolve|connect-to|config|url=|input-file|base|unix|abstract)|^(?i:-(proxy|uri:))`)
)

// fetch allows only URLs of this machine: every word that is not an option or its value counts as one.
func fetch(c command) error {
	for i, a := range c.args {
		switch {
		case strings.HasPrefix(a, "-"):
			if goesElsewhere(c, a) {
				return errNotLocal
			}
		case i > 0 && takesValue.MatchString(c.args[i-1]):
		case !localURL.MatchString(a):
			return errNotLocal
		}
	}
	return nil
}

func goesElsewhere(c command, option string) bool {
	const valued = "oHdXuAbcFTwmeE"
	one := []string{option}
	switch {
	case redirects.MatchString(option):
		return true
	case c.powershell:
		return false
	case c.name == "wget" && hasFlag(one, 'i', valued):
		return true
	}
	return hasFlag(one, 'x', valued) || hasFlag(one, 'K', valued)
}

// ---- programs that only read

var (
	readers = set("cat head tail ls dir wc stat file cmp diff grep egrep rg test [ [[ sha256sum " +
		"echo printf write-output write-host " +
		"get-content gc get-childitem gci select-string test-path get-filehash")
	gitReaders = set("diff log show status grep blame ls-files ls-tree cat-file rev-parse merge-base check-ignore add")
	// writes: options that make a reader write a file or start a program.
	writes    = regexp.MustCompile(`^(--(outp|pre|open-files-in-pager|ext-diff|textconv)|-O)`)
	sedPrints = regexp.MustCompile(`^[0-9,$p;]+$`)
)

// powershellSafe: programs that take no names from a PowerShell pipe.
var powershellSafe = set("go git gh npm pnpm task docker npx select-object select sort-object sort where-object where measure-object measure format-table format-list out-string")

var namesFromPipe = set("xargs parallel")

// takesNames: the command may change files whose names a reader on the same line gives it, through a variable, a
// substitution or a pipe.
func (c command) takesNames() bool {
	switch {
	case c.name == "" || c.onlyReads() || movers[c.name] || c.filters():
		return false
	case slices.ContainsFunc(c.all, func(w string) bool { return namesFromPipe[baseName(w)] }):
		return true
	case interpreters[c.name], evaluators[c.name], c.powershell && !powershellSafe[c.name]:
		return true
	}
	return c.hasVariable()
}

// hasVariable ignores messages and the name of the current branch.
func (c command) hasVariable() bool {
	text := c.message()
	for i, w := range c.all {
		if strings.Contains(strings.ReplaceAll(w, ownMark, ""), "$") && !text(i) {
			return true
		}
	}
	return false
}

// filters: awk and sed that only print. Their "$" is a field or a line end.
func (c command) filters() bool {
	switch c.name {
	case "awk":
		return !slices.ContainsFunc(c.args, awkWrites.MatchString)
	case "sed":
		return !hasFlag(c.args, 'i', "ef") && !hasOption(c.args, "--in-place", 3) && !slices.ContainsFunc(c.args, func(a string) bool { return strings.Contains(a, "$()") })
	}
	return false
}

var awkWrites = regexp.MustCompile(`[>|]|system|getline|^-i`)

// onlyReads: the command shows files and changes none. Its redirections are judged separately.
func (c command) onlyReads() bool {
	if slices.ContainsFunc(c.args, writes.MatchString) {
		return false
	}
	switch c.name {
	case "git":
		sub, _, err := gitSubcommand(c.args)
		return err == nil && gitReaders[sub]
	case "sed": // only "sed -n 1,20p file"
		return len(c.args) > 1 && c.args[0] == "-n" && sedPrints.MatchString(c.args[1]) && !strings.HasPrefix(strings.Join(c.args[2:], " "), "-") && !strings.Contains(strings.Join(c.args[2:], " "), " -")
	}
	return readers[c.name]
}
