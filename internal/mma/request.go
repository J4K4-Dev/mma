package mma

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/J4K4-Dev/mma/internal/identity"
	"github.com/J4K4-Dev/mma/internal/scope"
)

// Kind of request.
type Kind string

const (
	// Session: a time-boxed session in which the agent may run commands that
	// match its patterns, or any command when it has none.
	Session Kind = "session"
	// Once: exact commands, approved by hash, run once in order.
	Once Kind = "once"
)

// Status of a request.
type Status string

const (
	Pending   Status = "pending"   // waiting for a decision
	Approved  Status = "approved"  // session open, or one-shot ready to run
	Rejected  Status = "rejected"  // an approver said no
	Withdrawn Status = "withdrawn" // the agent withdrew it before a decision
	Expired   Status = "expired"   // nobody decided in time
	Closed    Status = "closed"    // the agent ended its session
	Revoked   Status = "revoked"   // an approver ended the session or one-shot
	Ended     Status = "ended"     // the session ran out
	Used      Status = "used"      // the one-shot request was run
	Lapsed    Status = "lapsed"    // the approved one-shot request was not run in time
)

// Limits on what an agent can ask for.
const (
	MaxLabel    = 200
	MaxCommands = 16
	MaxPatterns = 32
	MaxArgs     = 256
	MaxArgLen   = 4096
)

// Request is one request and, once decided, its grant. It is stored as
// JSON in the state directory, which only root can read or write.
type Request struct {
	Code  string `json:"code"`
	Nonce string `json:"nonce"`
	Kind  Kind   `json:"kind"`
	// Label is written by the agent. It is shown, never trusted.
	Label    string            `json:"label"`
	Identity identity.Identity `json:"identity"`
	Key      string            `json:"key"`
	// Cwd is where the commands run: the requester's working directory.
	Cwd      string          `json:"cwd,omitempty"`
	Commands [][]string      `json:"commands,omitempty"`
	Allow    []scope.Pattern `json:"allow,omitempty"`
	Minutes  int             `json:"minutes,omitempty"`
	Created  int64           `json:"created"`
	Expires  int64           `json:"expires"`
	Warnings []string        `json:"warnings,omitempty"`
	// Seq orders requests made within the same second; it is not shown.
	Seq int64 `json:"seq"`
	// Hash covers everything the approver is shown. Decisions name it, and a
	// signed decision signs it, so an approval covers exactly this request.
	Hash string `json:"hash"`

	Status    Status `json:"status"`
	Decided   int64  `json:"decided,omitempty"`
	DecidedBy string `json:"decided_by,omitempty"`
	Reason    string `json:"reason,omitempty"`
	// Until is when an approved session ends, or when an approved one-shot
	// request can no longer be run.
	Until int64 `json:"until,omitempty"`
	Ended int64 `json:"ended,omitempty"`
}

// ComputeHash returns the hash of the fields the approver sees.
func (r *Request) ComputeHash() string {
	subject := struct {
		V        int             `json:"v"`
		Code     string          `json:"code"`
		Nonce    string          `json:"nonce"`
		Kind     Kind            `json:"kind"`
		Label    string          `json:"label"`
		Key      string          `json:"key"`
		Cwd      string          `json:"cwd"`
		Commands [][]string      `json:"commands"`
		Allow    []scope.Pattern `json:"allow"`
		Minutes  int             `json:"minutes"`
		Created  int64           `json:"created"`
		Expires  int64           `json:"expires"`
	}{1, r.Code, r.Nonce, r.Kind, r.Label, r.Key, r.Cwd, r.Commands, r.Allow, r.Minutes, r.Created, r.Expires}
	b, _ := json.Marshal(subject)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Unscoped reports whether a session allows any command.
func (r *Request) Unscoped() bool { return r.Kind == Session && len(r.Allow) == 0 }

// Open reports whether the request is an approved session or one-shot that
// can still be used at time now.
func (r *Request) Open(now time.Time) bool {
	return r.Status == Approved && now.Unix() < r.Until
}

// Describe is the text an approver sees. Every approval channel shows it.
func (r *Request) Describe() string {
	var b strings.Builder
	switch r.Kind {
	case Session:
		fmt.Fprintf(&b, "Request %s: root session for %d min, in %s\n", r.Code, r.Minutes, scope.Quote(r.Cwd))
	case Once:
		fmt.Fprintf(&b, "Request %s: run once, in %s\n", r.Code, scope.Quote(r.Cwd))
	}
	fmt.Fprintf(&b, "  Label (written by the agent): %s\n", quoteLabel(r.Label))
	fmt.Fprintf(&b, "  Asked by: %s\n", r.Identity.String())
	switch {
	case r.Kind == Once:
		b.WriteString("  Commands, as root, in this order:\n")
		for i, c := range r.Commands {
			fmt.Fprintf(&b, "    %d. %s\n", i+1, scope.Command(c))
		}
	case r.Unscoped():
		b.WriteString("  Allows: ANY command as root (unscoped session)\n")
	default:
		b.WriteString("  Allows, as root, commands matching:\n")
		for _, p := range r.Allow {
			fmt.Fprintf(&b, "    %s\n", p.String())
		}
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "  WARNING: %s\n", w)
	}
	fmt.Fprintf(&b, "  Hash: %s\n", r.Hash)
	return b.String()
}

func quoteLabel(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

var codeRE = regexp.MustCompile(`^[A-HJ-NP-Z2-9]{4}$`)

// ValidCode reports whether s looks like a request code, such as K7Q2.
func ValidCode(s string) bool { return codeRE.MatchString(s) }

// ErrInvalid is wrapped by every validation error of a request.
var ErrInvalid = errors.New("invalid request")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// CheckLabel refuses empty labels, overlong ones and labels with control or
// invisible formatting characters, which could hide or reorder text in the
// approver's terminal.
func CheckLabel(s string) error {
	if strings.TrimSpace(s) == "" {
		return invalid("give a label that says what this is for, such as \"Restart the Ente container\"")
	}
	if !utf8.ValidString(s) {
		return invalid("label is not valid UTF-8")
	}
	if utf8.RuneCountInString(s) > MaxLabel {
		return invalid("label is longer than %d characters", MaxLabel)
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return invalid("label contains a control or formatting character")
		}
	}
	return nil
}

// ResolveProgram turns a program name into the absolute path of the file that
// runs: a bare name is looked up in path (MMA's own, never the caller's), an
// absolute path is taken as it is, and symlinks are then resolved, so the
// approver sees, the hash covers and MMA executes the real file. Relative
// paths with a slash are refused, and so are paths under /proc and /dev,
// whose links point at the caller's files.
func ResolveProgram(name, path string) (string, error) {
	if name == "" {
		return "", invalid("empty program name")
	}
	if strings.ContainsRune(name, '/') {
		if !filepath.IsAbs(name) {
			return "", invalid("program %q: use a bare name or an absolute path", name)
		}
		return resolveFile(filepath.Clean(name))
	}
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		p := filepath.Join(dir, name)
		if isExecutable(p) {
			return resolveFile(p)
		}
	}
	return "", invalid("program %q not found in %s", name, path)
}

func resolveFile(p string) (string, error) {
	if pseudoPath(p) {
		return "", invalid("program %s is under /proc or /dev", p)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil || !isExecutable(real) {
		return "", invalid("program %s does not exist or is not executable", p)
	}
	if pseudoPath(real) {
		return "", invalid("program %s resolves to %s, under /proc or /dev", p, real)
	}
	return real, nil
}

func isExecutable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// CheckArgv validates one command line and resolves its program.
func CheckArgv(argv []string, path string) ([]string, error) {
	if len(argv) == 0 {
		return nil, invalid("empty command")
	}
	if len(argv) > MaxArgs {
		return nil, invalid("command has more than %d arguments", MaxArgs)
	}
	for _, a := range argv {
		if len(a) > MaxArgLen {
			return nil, invalid("argument longer than %d bytes", MaxArgLen)
		}
		if strings.ContainsRune(a, 0) {
			return nil, invalid("argument contains a NUL byte")
		}
	}
	prog, err := ResolveProgram(argv[0], path)
	if err != nil {
		return nil, err
	}
	out := append([]string{prog}, argv[1:]...)
	return out, nil
}
