package mma

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"

	"github.com/J4K4-Dev/mma/internal/scope"
)

// DefaultConfigPath is where the root side reads its configuration.
const DefaultConfigPath = "/etc/mma/config.toml"

// Duration is a time.Duration written as "15m" in TOML.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Hook runs a command for events. The event is JSON on standard input.
type Hook struct {
	// Events to run for, such as "request.created". Empty means all.
	Events []string `toml:"events"`
	// Command is the program and its arguments; the program is an absolute path.
	Command []string `toml:"command"`
	// User to run as. Empty runs as root, which is what MMA runs as.
	User string `toml:"user"`
	// Timeout after which the hook is killed. Default 10s.
	Timeout Duration `toml:"timeout"`
}

// Config is /etc/mma/config.toml. Every field is optional.
type Config struct {
	StateDir string `toml:"state_dir"`
	Log      string `toml:"log"`
	// Path is the PATH that program names are resolved with, for patterns,
	// one-shot commands and session commands alike.
	Path string `toml:"path"`

	RequestTTL     Duration `toml:"request_ttl"`     // how long a request waits for an answer
	OnceTTL        Duration `toml:"once_ttl"`        // how long an approved one-shot request may be run
	DefaultSession Duration `toml:"default_session"` // session length when the agent names none
	MaxSession     Duration `toml:"max_session"`
	MaxPending     int      `toml:"max_pending"`
	AllowUnscoped  *bool    `toml:"allow_unscoped"` // sessions without patterns; default true

	// Approvers are the users who may decide on the command line, as root
	// (directly or through sudo). Default ["root"].
	Approvers []string `toml:"approvers"`
	// ApproverKeys is a directory of NAME.pub files with ed25519 public keys
	// whose signed decisions "mma decide" accepts.
	ApproverKeys string `toml:"approver_keys"`
	// ApproveHint is shown to the agent after a request; {code} is replaced.
	ApproveHint string `toml:"approve_hint"`

	// Identity lists the identity providers in order: "tailscale", "unit",
	// "amp-thread", "label". The Unix user is always first.
	Identity  []string `toml:"identity"`
	Tailscale struct {
		// A regular expression for peer host names that carry an Amp thread
		// ID in their first group, such as "^amp-orb-t-([0-9a-f-]{36})$".
		AmpThreadHostname string `toml:"amp_thread_hostname"`
		Tailscaled        string `toml:"tailscaled"`
	} `toml:"tailscale"`
	Units []string `toml:"units"`

	Hooks []Hook `toml:"hooks"`

	// Warnings attach the approver's own notes to the commands and session
	// patterns they match. MMA ships with none.
	Warnings []WarningRule `toml:"warnings"`
}

// WarningRule shows Warning under every one-shot command that Match matches
// and every session pattern that allows such a command.
type WarningRule struct {
	// Match is a pattern in the --allow syntax, such as "docker volume rm **".
	Match   string `toml:"match"`
	Warning string `toml:"warning"`
}

// Defaults fills in every unset field.
func (c *Config) Defaults() {
	def := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	defD := func(d *Duration, v time.Duration) {
		if d.Duration == 0 {
			d.Duration = v
		}
	}
	def(&c.StateDir, "/run/mma")
	def(&c.Log, "/var/lib/mma/audit.log")
	def(&c.Path, "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
	def(&c.ApproverKeys, "/etc/mma/approver-keys")
	def(&c.ApproveHint, "mma grant ok {code}")
	def(&c.Tailscale.Tailscaled, "/usr/sbin/tailscaled")
	defD(&c.RequestTTL, 15*time.Minute)
	defD(&c.OnceTTL, 15*time.Minute)
	defD(&c.DefaultSession, 5*time.Minute)
	defD(&c.MaxSession, 30*time.Minute)
	if c.MaxPending == 0 {
		c.MaxPending = 8
	}
	if c.AllowUnscoped == nil {
		t := true
		c.AllowUnscoped = &t
	}
	if c.Approvers == nil {
		c.Approvers = []string{"root"}
	}
	if c.Identity == nil {
		c.Identity = []string{"amp-thread", "label"}
	}
	for i := range c.Hooks {
		defD(&c.Hooks[i].Timeout, 10*time.Second)
	}
}

// Validate checks values that Defaults cannot fix.
func (c *Config) Validate() error {
	if c.DefaultSession.Duration > c.MaxSession.Duration {
		return errors.New("default_session is longer than max_session")
	}
	if c.MaxSession.Duration < time.Minute {
		return errors.New("max_session must be at least 1m")
	}
	for _, p := range c.Identity {
		switch p {
		case "tailscale", "unit", "amp-thread", "label":
		default:
			return fmt.Errorf("unknown identity provider %q", p)
		}
	}
	if c.Tailscale.AmpThreadHostname != "" {
		if _, err := regexp.Compile(c.Tailscale.AmpThreadHostname); err != nil {
			return fmt.Errorf("tailscale.amp_thread_hostname: %w", err)
		}
	}
	for i, h := range c.Hooks {
		if len(h.Command) == 0 || !filepath.IsAbs(h.Command[0]) {
			return fmt.Errorf("hook %d: command must start with an absolute path", i)
		}
		for _, e := range h.Events {
			if !knownEvents[e] {
				return fmt.Errorf("hook %d: unknown event %q", i, e)
			}
		}
	}
	for i, w := range c.Warnings {
		p := scope.Parse(w.Match)
		if len(p) == 0 {
			return fmt.Errorf("warning %d: empty match", i)
		}
		// The program is resolved per request; check the rest of the shape.
		p = append(scope.Pattern{"/" + strings.TrimPrefix(p[0], "/")}, p[1:]...)
		if err := p.Validate(); err != nil {
			return fmt.Errorf("warning %d: %v", i, err)
		}
		if strings.TrimSpace(w.Warning) == "" {
			return fmt.Errorf("warning %d: empty warning", i)
		}
		for _, r := range w.Warning {
			if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
				return fmt.Errorf("warning %d: warning contains a control or formatting character", i)
			}
		}
	}
	if _, err := c.ApproverUIDs(); err != nil {
		return err
	}
	return nil
}

// ApproverUIDs resolves Approvers to user IDs.
func (c *Config) ApproverUIDs() (map[int]bool, error) {
	out := map[int]bool{}
	for _, name := range c.Approvers {
		if n, err := strconv.Atoi(name); err == nil {
			out[n] = true
			continue
		}
		u, err := user.Lookup(name)
		if err != nil {
			return nil, fmt.Errorf("approver %q: %w", name, err)
		}
		n, _ := strconv.Atoi(u.Uid)
		out[n] = true
	}
	return out, nil
}

// LoadConfig reads a configuration file. A missing file gives the defaults.
func LoadConfig(path string) (*Config, error) {
	c := &Config{}
	if _, err := os.Stat(path); err == nil {
		md, err := toml.DecodeFile(path, c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			return nil, fmt.Errorf("%s: unknown setting %s", path, und[0])
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	c.Defaults()
	return c, c.Validate()
}

// CheckTrusted refuses a path that someone other than root could change: the
// path and every directory above it must be owned by root and not writable by
// group or others, both as written and after resolving symlinks, so a
// root-owned link cannot point at a file of the caller. Paths under /proc and
// /dev are refused: their links, such as /proc/self/fd/0 and /dev/stdin, are
// root's but point at the caller's files. A missing path is fine; its parents
// are still checked, and a dangling symlink is refused.
func CheckTrusted(path string) error {
	return checkTrusted(path, func(uid uint32) bool { return uid == 0 })
}

func checkTrusted(path string, trustedOwner func(uint32) bool) error {
	p, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if pseudoPath(p) {
		return fmt.Errorf("%s is under /proc or /dev", p)
	}
	if err := checkChain(p, trustedOwner); err != nil {
		return err
	}
	real, err := resolveExisting(p)
	if err != nil {
		return err
	}
	if pseudoPath(real) {
		return fmt.Errorf("%s resolves to %s, under /proc or /dev", p, real)
	}
	if real == p {
		return nil
	}
	return checkChain(real, trustedOwner)
}

// pseudoPath reports whether p is under /proc or /dev.
func pseudoPath(p string) bool {
	for _, d := range []string{"/proc", "/dev"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// checkChain checks p and every directory above it, as written.
func checkChain(p string, trustedOwner func(uint32) bool) error {
	for {
		fi, err := os.Lstat(p)
		if err == nil {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || !trustedOwner(st.Uid) {
				return fmt.Errorf("%s is not owned by root", p)
			}
			if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("%s is writable by group or others", p)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
	}
}

// resolveExisting resolves the symlinks of p as far as it exists: the
// existing part is resolved and the missing rest appended.
func resolveExisting(p string) (string, error) {
	real, err := filepath.EvalSymlinks(p)
	if err == nil {
		return real, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if _, err := os.Lstat(p); err == nil {
		return "", fmt.Errorf("%s is a symlink to a missing file", p)
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p, nil
	}
	rp, err := resolveExisting(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(rp, filepath.Base(p)), nil
}
