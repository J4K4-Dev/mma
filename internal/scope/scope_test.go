package scope

import "testing"

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern string
		argv    []string
		want    bool
	}{
		// One glob per argument, exact argument count.
		{"/usr/bin/docker restart *", []string{"/usr/bin/docker", "restart", "ente-museum"}, true},
		{"/usr/bin/docker restart *", []string{"/usr/bin/docker", "restart"}, false},
		{"/usr/bin/docker restart *", []string{"/usr/bin/docker", "restart", "a", "b"}, false},
		{"/usr/bin/docker restart *", []string{"/usr/bin/docker", "rm", "a"}, false},
		// The program must be the same resolved path.
		{"/usr/bin/docker restart *", []string{"/usr/local/bin/docker", "restart", "a"}, false},
		// A leading wildcard never matches an option.
		{"/usr/bin/docker restart *", []string{"/usr/bin/docker", "restart", "--help"}, false},
		{"/usr/bin/docker restart ?", []string{"/usr/bin/docker", "restart", "-"}, false},
		{"/usr/bin/docker logs --tail=* *", []string{"/usr/bin/docker", "logs", "--tail=50", "web"}, true},
		// Shell syntax is just characters inside one argument; nothing is split.
		{"/usr/bin/docker restart *", []string{"/usr/bin/docker", "restart", "web; rm -rf /"}, true},
		{"/usr/bin/docker restart web*", []string{"/usr/bin/docker", "restart", "web", "&&", "id"}, false},
		// "**" takes any rest, including none and options.
		{"/usr/bin/journalctl -u * **", []string{"/usr/bin/journalctl", "-u", "x"}, true},
		{"/usr/bin/journalctl -u * **", []string{"/usr/bin/journalctl", "-u", "x", "-n", "50"}, true},
		{"/usr/bin/journalctl -u * **", []string{"/usr/bin/journalctl", "-n", "50"}, false},
		// "/" is an ordinary character.
		{"/usr/bin/cat /var/log/*", []string{"/usr/bin/cat", "/var/log/../../etc/shadow"}, true},
		{"/usr/bin/cat /var/log/*.log", []string{"/usr/bin/cat", "/var/log/a/b.log"}, true},
		{"/usr/bin/cat /var/log/*.log", []string{"/usr/bin/cat", "/var/log/a.txt"}, false},
		// Escapes make wildcards literal.
		{`/usr/bin/echo a\*`, []string{"/usr/bin/echo", "a*"}, true},
		{`/usr/bin/echo a\*`, []string{"/usr/bin/echo", "ab"}, false},
		// Middle wildcards with backtracking.
		{"/usr/bin/x a*b*c", []string{"/usr/bin/x", "aXbYbZc"}, true},
		{"/usr/bin/x a*b*c", []string{"/usr/bin/x", "aXbYbZ"}, false},
		{"/usr/bin/x *", []string{"/usr/bin/x", ""}, true},
		{"/usr/bin/x", []string{"/usr/bin/x"}, true},
		{"/usr/bin/x", []string{"/usr/bin/x", "y"}, false},
	}
	for _, c := range cases {
		p := Parse(c.pattern)
		if err := p.Validate(); err != nil {
			t.Fatalf("%q: %v", c.pattern, err)
		}
		if got := p.Match(c.argv); got != c.want {
			t.Errorf("%q vs %q: got %v, want %v", c.pattern, c.argv, got, c.want)
		}
	}
}

func TestValidate(t *testing.T) {
	bad := map[string]Pattern{
		"relative program":  {"docker", "ps"},
		"wildcard program":  {"/usr/bin/*"},
		"** not last":       {"/usr/bin/x", "**", "y"},
		"** inside element": {"/usr/bin/x", "a**"},
		"dangling escape":   {"/usr/bin/x", `a\`},
		"control character": {"/usr/bin/x", "a\nb"},
		"empty":             {},
	}
	for name, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: %q validated", name, p)
		}
	}
	if err := (Pattern{"/usr/bin/x", `a\\`}).Validate(); err != nil {
		t.Errorf("escaped backslash: %v", err)
	}
}

func TestQuoteShowsWhatRuns(t *testing.T) {
	cases := map[string]string{
		"plain":           "plain",
		"two words":       "'two words'",
		"it's":            `'it'\''s'`,
		"":                "''",
		"a\x1b[2Kb":       `$'a\x1b[2Kb'`,
		"evil\u202etxt":   `$'evil\u202etxt'`,
		"zero\u200bwidth": `$'zero\u200bwidth'`,
		"bad\xffutf8":     `$'bad\xffutf8'`,
		"new\nline":       `$'new\x0aline'`,
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
	got := Pattern{"/usr/bin/docker", "logs", "*", "**"}.String()
	if got != "/usr/bin/docker logs * **" {
		t.Errorf("pattern rendered as %s", got)
	}
}
