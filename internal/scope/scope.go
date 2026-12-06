// Package scope matches commands against session patterns and renders
// commands and patterns for the approver.
//
// A pattern is a list of elements that is matched against a command's
// argument vector, one element per argument, never against a shell string:
//
//   - The first element is the program. It is literal (no wildcards) and is
//     resolved to an absolute path before the request is stored, so the
//     approver sees exactly which binary may run.
//   - Every other element is a glob for exactly one argument: "*" matches any
//     run of characters, "?" matches one character, and "\" makes the next
//     character literal. "/" is an ordinary character.
//   - An element that starts with a wildcard never matches an argument that
//     starts with "-". So "docker restart *" allows "docker restart web" but
//     not "docker restart --help"; write "--tail=*" or use "**" to allow
//     options.
//   - "**" as the last element matches any number of further arguments,
//     including none and including options.
//   - Without a trailing "**" the command must have exactly as many arguments
//     as the pattern has elements.
package scope

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Pattern is one allowed command shape. Pattern[0] is an absolute program path.
type Pattern []string

// Limits for patterns.
const (
	MaxElements   = 64
	MaxElementLen = 1024
)

// Parse splits a pattern written as one string, such as "docker logs * **",
// at whitespace. There is no quoting; write "?" for a space in an argument, or
// pass the pattern as a JSON array instead.
func Parse(s string) Pattern {
	return Pattern(strings.Fields(s))
}

// Validate checks the pattern's shape. The program must already be absolute.
func (p Pattern) Validate() error {
	if len(p) == 0 {
		return errors.New("empty pattern")
	}
	if len(p) > MaxElements {
		return fmt.Errorf("pattern has more than %d elements", MaxElements)
	}
	if !strings.HasPrefix(p[0], "/") {
		return fmt.Errorf("pattern program %q is not an absolute path", p[0])
	}
	if strings.ContainsAny(p[0], `*?\`) {
		return fmt.Errorf("pattern program %q must not contain wildcards", p[0])
	}
	for i, el := range p {
		if len(el) > MaxElementLen {
			return fmt.Errorf("pattern element %d is longer than %d bytes", i, MaxElementLen)
		}
		if !utf8.ValidString(el) {
			return fmt.Errorf("pattern element %d is not valid UTF-8", i)
		}
		for _, r := range el {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("pattern element %d contains a control character", i)
			}
		}
		if i == 0 {
			continue
		}
		if el == "**" {
			if i != len(p)-1 {
				return errors.New(`"**" is allowed only as the last element`)
			}
			continue
		}
		if strings.Contains(el, "**") {
			return fmt.Errorf(`pattern element %q: "**" must stand alone`, el)
		}
		if escapeDangling(el) {
			return fmt.Errorf(`pattern element %q ends in a lone "\"`, el)
		}
	}
	return nil
}

func escapeDangling(el string) bool {
	n := 0
	for i := len(el) - 1; i >= 0 && el[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// Match reports whether argv, whose argv[0] is already resolved to an absolute
// path, is allowed by the pattern.
func (p Pattern) Match(argv []string) bool {
	if len(p) == 0 || len(argv) == 0 || argv[0] != p[0] {
		return false
	}
	rest := p[1:]
	tail := len(rest) > 0 && rest[len(rest)-1] == "**"
	if tail {
		rest = rest[:len(rest)-1]
	}
	args := argv[1:]
	if tail {
		if len(args) < len(rest) {
			return false
		}
	} else if len(args) != len(rest) {
		return false
	}
	for i, g := range rest {
		if !matchArg(g, args[i]) {
			return false
		}
	}
	return true
}

func matchArg(glob, v string) bool {
	if strings.HasPrefix(v, "-") && (strings.HasPrefix(glob, "*") || strings.HasPrefix(glob, "?")) {
		return false
	}
	return globMatch(glob, v)
}

// globMatch matches s against a glob with "*", "?" and "\" escapes.
func globMatch(pat, s string) bool {
	p, r := []rune(pat), []rune(s)
	pi, si := 0, 0
	starP, starS := -1, 0
	for si < len(r) {
		if pi < len(p) {
			switch p[pi] {
			case '*':
				starP, starS = pi, si
				pi++
				continue
			case '?':
				pi++
				si++
				continue
			case '\\':
				if pi+1 < len(p) && p[pi+1] == r[si] {
					pi += 2
					si++
					continue
				}
			default:
				if p[pi] == r[si] {
					pi++
					si++
					continue
				}
			}
		}
		if starP >= 0 {
			starS++
			si = starS
			pi = starP + 1
			continue
		}
		return false
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// AnyMatch reports whether any pattern allows argv. An empty list allows
// nothing; unscoped sessions are handled by the caller.
func AnyMatch(ps []Pattern, argv []string) bool {
	for _, p := range ps {
		if p.Match(argv) {
			return true
		}
	}
	return false
}
