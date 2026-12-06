package scope

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Quote renders one argument for the approver as POSIX shell would read it.
// The output is plain printable ASCII: control characters, escape sequences,
// invisible and bidirectional Unicode characters and invalid UTF-8 are shown
// as $'\x1b' or $'\u202e' escapes, so what the approver sees is what runs.
func Quote(s string) string { return quote(s, "") }

// QuoteGlob renders a pattern element; "*", "?" and "\" stay visible as they
// are, since they are the pattern syntax.
func QuoteGlob(s string) string { return quote(s, `*?\`) }

func quote(s, extraSafe string) string {
	if s == "" {
		return "''"
	}
	safe, printable := true, true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			printable = false
			safe = false
			break
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte("_@%+=:,./-", c) >= 0 || strings.IndexByte(extraSafe, c) >= 0) {
			safe = false
		}
	}
	if safe {
		return s
	}
	if printable {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	var b strings.Builder
	b.WriteString("$'")
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\\' || r == '\'':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r < 0x7f:
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xffff:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
		i += size
	}
	b.WriteByte('\'')
	return b.String()
}

// Command renders an argument vector.
func Command(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = Quote(a)
	}
	return strings.Join(parts, " ")
}

// String renders a pattern.
func (p Pattern) String() string {
	parts := make([]string, len(p))
	for i, a := range p {
		if i == 0 {
			parts[i] = Quote(a)
		} else {
			parts[i] = QuoteGlob(a)
		}
	}
	return strings.Join(parts, " ")
}
