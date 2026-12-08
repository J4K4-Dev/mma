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

// Overlaps reports whether some command matches both p and q, such as
// "docker **" and "docker volume rm *". Both programs must already be
// resolved.
func (p Pattern) Overlaps(q Pattern) bool {
	if len(p) == 0 || len(q) == 0 || p[0] != q[0] {
		return false
	}
	split := func(x Pattern) ([]string, bool) {
		rest := x[1:]
		if len(rest) > 0 && rest[len(rest)-1] == "**" {
			return rest[:len(rest)-1], true
		}
		return rest, false
	}
	pa, ptail := split(p)
	qa, qtail := split(q)
	if len(pa) > len(qa) && !qtail || len(qa) > len(pa) && !ptail {
		return false
	}
	for i := 0; i < len(pa) && i < len(qa); i++ {
		if !argsOverlap(pa[i], qa[i]) {
			return false
		}
	}
	return true
}

// globToken is one unit of a glob: '*', '?' or a literal rune.
type globToken struct {
	wild rune // '*' or '?', or 0 for a literal
	lit  rune
}

func tokenize(glob string) []globToken {
	var out []globToken
	r := []rune(glob)
	for i := 0; i < len(r); i++ {
		switch {
		case r[i] == '*' || r[i] == '?':
			out = append(out, globToken{wild: r[i]})
		case r[i] == '\\' && i+1 < len(r):
			i++
			out = append(out, globToken{lit: r[i]})
		default:
			out = append(out, globToken{lit: r[i]})
		}
	}
	return out
}

// argsOverlap reports whether some argument matches both globs under the
// rules of matchArg, including that a glob starting with a wildcard never
// matches an argument starting with "-". It searches the product of the two
// globs' automata.
func argsOverlap(a, b string) bool {
	ta, tb := tokenize(a), tokenize(b)
	noDash := len(ta) > 0 && ta[0].wild != 0 || len(tb) > 0 && tb[0].wild != 0
	type state struct {
		i, j    int
		started bool
	}
	seen := map[state]bool{}
	stack := []state{{}}
	for len(stack) > 0 {
		s := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[s] {
			continue
		}
		seen[s] = true
		if s.i == len(ta) && s.j == len(tb) {
			return true
		}
		// A star may match nothing.
		if s.i < len(ta) && ta[s.i].wild == '*' {
			stack = append(stack, state{s.i + 1, s.j, s.started})
		}
		if s.j < len(tb) && tb[s.j].wild == '*' {
			stack = append(stack, state{s.i, s.j + 1, s.started})
		}
		if s.i == len(ta) || s.j == len(tb) {
			continue
		}
		// Both globs consume one shared character.
		x, y := ta[s.i], tb[s.j]
		var c rune // the character both must accept; 0 when any will do
		switch {
		case x.wild == 0 && y.wild == 0:
			if x.lit != y.lit {
				continue
			}
			c = x.lit
		case x.wild == 0:
			c = x.lit
		case y.wild == 0:
			c = y.lit
		}
		if c == '-' && noDash && !s.started {
			continue
		}
		ni, nj := s.i+1, s.j+1
		if x.wild == '*' {
			ni = s.i
		}
		if y.wild == '*' {
			nj = s.j
		}
		stack = append(stack, state{ni, nj, true})
	}
	return false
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
