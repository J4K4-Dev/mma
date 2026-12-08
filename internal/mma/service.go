package mma

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/J4K4-Dev/mma/internal/identity"
	"github.com/J4K4-Dev/mma/internal/scope"
)

// Keep is how long a finished request stays in the state directory, so that
// "mma wait" and "mma status" can still report how it ended.
const Keep = time.Hour

// Service holds the state and every operation on it. All operations take an
// exclusive lock on the state directory, so concurrent calls are safe.
type Service struct {
	Cfg   *Config
	Audit Audit
	Now   func() time.Time
	// Self is MMA's own executable; it may not be the program of a
	// one-shot command or a session pattern.
	Self string
	// Trusted checks that a program can only be changed by root. In
	// production it is CheckTrusted.
	Trusted func(path string) error
}

// New returns a Service for cfg with production defaults.
func New(cfg *Config) *Service {
	self, _ := os.Executable()
	if self != "" {
		if p, err := filepath.EvalSymlinks(self); err == nil {
			self = p
		}
	}
	return &Service{Cfg: cfg, Audit: Audit{Path: cfg.Log}, Now: time.Now, Self: self, Trusted: CheckTrusted}
}

// Errors the CLI maps to exit codes.
var (
	ErrNoSession    = errors.New("no open session allows this command")
	ErrNotFound     = errors.New("no such request")
	ErrSelfApproval = errors.New("the requester cannot decide on its own request")
	ErrHashMismatch = errors.New("the request is not the one that was shown: hash does not match")
)

func (s *Service) dir() string { return filepath.Join(s.Cfg.StateDir, "requests") }

// tx runs fn under the state lock, after expiring what is due. Hooks run after
// the lock is released, so a slow hook never blocks other callers.
//
// The state decides what runs as root, so the state directory, its requests
// directory and its lock must be root's along the whole path, also when
// state_dir is configured somewhere else than /run/mma.
func (s *Service) tx(fn func(now time.Time, ev *[]Event) error) error {
	lock := filepath.Join(s.Cfg.StateDir, ".lock")
	if err := s.trusted(s.Cfg.StateDir); err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir(), 0o700); err != nil {
		return err
	}
	_ = os.Chmod(s.Cfg.StateDir, 0o700)
	for _, p := range []string{s.Cfg.StateDir, s.dir(), lock} {
		if err := s.trusted(p); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(lock, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return err
	}
	var events []Event
	now := s.Now()
	err = s.prune(now, &events)
	if err == nil {
		err = fn(now, &events)
	}
	f.Close()
	for _, e := range events {
		s.runHooks(e)
	}
	return err
}

func (s *Service) trusted(p string) error {
	if s.Trusted == nil {
		return nil
	}
	if err := s.Trusted(p); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	return nil
}

func (s *Service) load(code string) (*Request, error) {
	if !ValidCode(code) {
		return nil, fmt.Errorf("%w: a code looks like K7Q2", ErrNotFound)
	}
	b, err := os.ReadFile(filepath.Join(s.dir(), code+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, code)
	}
	if err != nil {
		return nil, err
	}
	r := &Request{}
	if err := json.Unmarshal(b, r); err != nil {
		return nil, fmt.Errorf("request %s: %w", code, err)
	}
	return r, nil
}

func (s *Service) save(r *Request) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir(), ".tmp-")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(s.dir(), r.Code+".json"))
}

func (s *Service) all() ([]*Request, error) {
	entries, err := os.ReadDir(s.dir())
	if err != nil {
		return nil, err
	}
	var out []*Request
	for _, e := range entries {
		code, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !ValidCode(code) {
			continue
		}
		r, err := s.load(code)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created != out[j].Created {
			return out[i].Created < out[j].Created
		}
		return out[i].Seq < out[j].Seq
	})
	return out, nil
}

// finish moves r to a final status, logs it and queues the event.
func (s *Service) finish(now time.Time, ev *[]Event, r *Request, st Status, event string, extra map[string]any) error {
	r.Status = st
	r.Ended = now.Unix()
	if err := s.Audit.Write(now, event, r, extra); err != nil {
		return err
	}
	if err := s.save(r); err != nil {
		return err
	}
	*ev = append(*ev, Event{Event: event, Time: now, Request: r})
	return nil
}

func (s *Service) prune(now time.Time, ev *[]Event) error {
	rs, err := s.all()
	if err != nil {
		return err
	}
	for _, r := range rs {
		switch {
		case r.Status == Pending && now.Unix() >= r.Expires:
			err = s.finish(now, ev, r, Expired, EvRequestExpired, nil)
		case r.Status == Approved && now.Unix() >= r.Until:
			st := Ended
			if r.Kind == Once {
				st = Lapsed
			}
			err = s.finish(now, ev, r, st, EvGrantEnded, nil)
		case r.Status != Pending && r.Status != Approved && now.Unix() >= r.Ended+int64(Keep/time.Second):
			err = os.Remove(filepath.Join(s.dir(), r.Code+".json"))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// NewRequest is what an agent asks for. Commands and the programs of Allow
// patterns may be bare names; they are resolved with the configured PATH.
type NewRequest struct {
	Kind     Kind       `json:"kind"`
	Label    string     `json:"label"`
	Minutes  int        `json:"minutes,omitempty"`
	Allow    [][]string `json:"allow,omitempty"`
	Commands [][]string `json:"commands,omitempty"`
	// Cwd is set by MMA to the caller's working directory, not by the agent.
	// Every command of the request runs there.
	Cwd string `json:"-"`
}

// checkProgram refuses MMA itself and programs that someone other than root
// could change after the approval.
func (s *Service) checkProgram(prog string) error {
	if s.Self != "" {
		if p, err := filepath.EvalSymlinks(prog); err == nil && p == s.Self {
			return invalid("mma cannot run itself")
		}
	}
	if s.Trusted != nil {
		if err := s.Trusted(prog); err != nil {
			return invalid("program %s is not safe to run as root: %v", prog, err)
		}
	}
	return nil
}

// prepare validates a new request and fills in a Request without code,
// times or hash.
func (s *Service) prepare(id identity.Identity, in NewRequest) (*Request, error) {
	in.Label = strings.TrimSpace(in.Label)
	if err := CheckLabel(in.Label); err != nil {
		return nil, err
	}
	r := &Request{Kind: in.Kind, Label: in.Label, Identity: id, Key: id.Key()}
	// Commands run in the caller's working directory, which decides what
	// make, git and the like read; it is shown, hashed and enforced.
	if !filepath.IsAbs(in.Cwd) {
		return nil, invalid("working directory %q is not absolute", in.Cwd)
	}
	r.Cwd = filepath.Clean(in.Cwd)
	switch in.Kind {
	case Session:
		if len(in.Commands) > 0 {
			return nil, invalid("a session takes patterns (allow), not commands")
		}
		maxMin := int(s.Cfg.MaxSession.Minutes())
		r.Minutes = in.Minutes
		if r.Minutes == 0 {
			r.Minutes = int(s.Cfg.DefaultSession.Minutes())
		}
		if r.Minutes < 1 || r.Minutes > maxMin {
			return nil, invalid("minutes must be between 1 and %d", maxMin)
		}
		if len(in.Allow) > MaxPatterns {
			return nil, invalid("more than %d patterns", MaxPatterns)
		}
		if len(in.Allow) == 0 && !*s.Cfg.AllowUnscoped {
			return nil, invalid("unscoped sessions are turned off here; name the commands with --allow")
		}
		for _, raw := range in.Allow {
			if len(raw) == 0 {
				return nil, invalid("empty pattern")
			}
			prog, err := ResolveProgram(raw[0], s.Cfg.Path)
			if err != nil {
				return nil, err
			}
			p := scope.Pattern(append([]string{prog}, raw[1:]...))
			if err := p.Validate(); err != nil {
				return nil, invalid("%v", err)
			}
			if err := s.checkProgram(prog); err != nil {
				return nil, err
			}
			r.Allow = append(r.Allow, p)
		}
	case Once:
		if len(in.Allow) > 0 || in.Minutes != 0 {
			return nil, invalid("a one-shot request takes commands, not patterns or minutes")
		}
		if len(in.Commands) == 0 {
			return nil, invalid("name the command to run")
		}
		if len(in.Commands) > MaxCommands {
			return nil, invalid("more than %d commands", MaxCommands)
		}
		for _, c := range in.Commands {
			argv, err := CheckArgv(c, s.Cfg.Path)
			if err != nil {
				return nil, err
			}
			if err := s.checkProgram(argv[0]); err != nil {
				return nil, err
			}
			r.Commands = append(r.Commands, argv)
		}
	default:
		return nil, invalid("kind must be %q or %q", Session, Once)
	}
	r.Warnings = s.warnings(r)
	return r, nil
}

// warnings applies the configured warning rules to each command or pattern
// of r. A rule applies to a session pattern when some command matches both,
// since the pattern allows that command. A rule whose program does not
// resolve matches nothing.
func (s *Service) warnings(r *Request) [][]string {
	type rule struct {
		p    scope.Pattern
		text string
	}
	var rules []rule
	for _, w := range s.Cfg.Warnings {
		p := scope.Parse(w.Match)
		prog, err := ResolveProgram(p[0], s.Cfg.Path)
		if err != nil {
			continue
		}
		rules = append(rules, rule{append(scope.Pattern{prog}, p[1:]...), w.Warning})
	}
	var out [][]string
	found := false
	add := func(match func(scope.Pattern) bool) {
		var ws []string
		for _, rl := range rules {
			if match(rl.p) {
				ws = append(ws, rl.text)
			}
		}
		found = found || len(ws) > 0
		out = append(out, ws)
	}
	for _, c := range r.Commands {
		add(func(p scope.Pattern) bool { return p.Match(c) })
	}
	for _, a := range r.Allow {
		add(func(p scope.Pattern) bool { return p.Overlaps(a) })
	}
	if !found {
		return nil
	}
	return out
}

const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func randomCode() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	return string(b), nil
}

// Create stores a new request. An earlier pending request of the same caller
// (the same key, whatever it declares) is withdrawn, so the approver sees one
// request per caller and one caller cannot fill max_pending.
func (s *Service) Create(id identity.Identity, in NewRequest) (*Request, error) {
	r, err := s.prepare(id, in)
	if err != nil {
		return nil, err
	}
	err = s.tx(func(now time.Time, ev *[]Event) error {
		rs, err := s.all()
		if err != nil {
			return err
		}
		pending := 0
		for _, old := range rs {
			if old.Status != Pending {
				continue
			}
			if old.Key == r.Key {
				if err := s.finish(now, ev, old, Withdrawn, EvRequestWithdrawn, map[string]any{"by": "replaced", "replaced_by_new_request": true}); err != nil {
					return err
				}
				continue
			}
			pending++
		}
		if pending >= s.Cfg.MaxPending {
			return fmt.Errorf("too many open requests (%d); wait until some are answered", pending)
		}
		for {
			if r.Code, err = randomCode(); err != nil {
				return err
			}
			if _, err := os.Stat(filepath.Join(s.dir(), r.Code+".json")); errors.Is(err, os.ErrNotExist) {
				break
			}
		}
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		r.Nonce = hex.EncodeToString(nonce)
		r.Created = now.Unix()
		for _, old := range rs {
			r.Seq = max(r.Seq, old.Seq+1)
		}
		r.Expires = now.Add(s.Cfg.RequestTTL.Duration).Unix()
		r.Status = Pending
		r.Hash = r.ComputeHash()
		extra := map[string]any{"minutes": r.Minutes, "cwd": r.Cwd}
		if r.Kind == Once {
			extra["commands"] = r.Commands
		} else {
			allow := []string{}
			for _, p := range r.Allow {
				allow = append(allow, p.String())
			}
			extra["allow"] = allow
		}
		if err := s.Audit.Write(now, EvRequestCreated, r, extra); err != nil {
			return err
		}
		if err := s.save(r); err != nil {
			return err
		}
		*ev = append(*ev, Event{Event: EvRequestCreated, Time: now, Request: r})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// Decision is an approver's yes or no on one request.
type Decision struct {
	Code    string
	Hash    string // must equal the request's hash: the approval covers exactly what was shown
	Approve bool
	Minutes int    // sessions only; 0 keeps what the agent asked for
	By      string // who decided, for the log: "user jakob" or "key phone"
	// ByUID is the Unix user who decided, or -1 for a signed decision.
	ByUID  int
	Reason string
}

// Decide approves or rejects a pending request. It refuses a decision whose
// hash does not match and a decision by the requesting Unix user.
func (s *Service) Decide(d Decision) (*Request, error) {
	var out *Request
	err := s.tx(func(now time.Time, ev *[]Event) error {
		r, err := s.load(d.Code)
		if err != nil {
			return err
		}
		if r.Status != Pending {
			return fmt.Errorf("request %s is %s, not waiting for a decision", r.Code, r.Status)
		}
		if d.Hash != r.Hash {
			return ErrHashMismatch
		}
		if d.ByUID >= 0 && d.ByUID == r.Identity.UID {
			return ErrSelfApproval
		}
		r.Decided = now.Unix()
		r.DecidedBy = d.By
		r.Reason = strings.Map(func(c rune) rune {
			if c < 0x20 || c == 0x7f {
				return -1
			}
			return c
		}, d.Reason)
		if len(r.Reason) > 200 {
			r.Reason = r.Reason[:200]
		}
		extra := map[string]any{"by": d.By}
		if d.Approve {
			r.Status = Approved
			switch r.Kind {
			case Session:
				if d.Minutes != 0 {
					maxMin := int(s.Cfg.MaxSession.Minutes())
					if d.Minutes < 1 || d.Minutes > maxMin {
						return fmt.Errorf("minutes must be between 1 and %d", maxMin)
					}
					r.Minutes = d.Minutes
				}
				r.Until = now.Add(time.Duration(r.Minutes) * time.Minute).Unix()
			case Once:
				if d.Minutes != 0 {
					return errors.New("a one-shot request takes no minutes")
				}
				r.Until = now.Add(s.Cfg.OnceTTL.Duration).Unix()
			}
			extra["decision"] = "approved"
			extra["minutes"] = r.Minutes
			extra["until"] = time.Unix(r.Until, 0).UTC().Format(time.RFC3339)
		} else {
			r.Status = Rejected
			r.Ended = now.Unix()
			extra["decision"] = "rejected"
			extra["reason"] = r.Reason
		}
		if err := s.Audit.Write(now, EvRequestDecided, r, extra); err != nil {
			return err
		}
		if err := s.save(r); err != nil {
			return err
		}
		*ev = append(*ev, Event{Event: EvRequestDecided, Time: now, Request: r})
		out = r
		return nil
	})
	return out, err
}

// Get returns one request.
func (s *Service) Get(code string) (*Request, error) {
	var out *Request
	err := s.tx(func(time.Time, *[]Event) error {
		r, err := s.load(code)
		out = r
		return err
	})
	return out, err
}

// List returns every request still on record, oldest first.
func (s *Service) List() ([]*Request, error) {
	var out []*Request
	err := s.tx(func(time.Time, *[]Event) error {
		var err error
		out, err = s.all()
		return err
	})
	return out, err
}

// Mine returns the caller's requests, oldest first.
func (s *Service) Mine(key string) ([]*Request, error) {
	rs, err := s.List()
	var out []*Request
	for _, r := range rs {
		if r.Key == key {
			out = append(out, r)
		}
	}
	return out, err
}

// Close ends the caller's open sessions and approved one-shot requests and
// withdraws its pending request. It only takes rights away.
func (s *Service) Close(key string) ([]*Request, error) {
	var out []*Request
	err := s.tx(func(now time.Time, ev *[]Event) error {
		rs, err := s.all()
		if err != nil {
			return err
		}
		for _, r := range rs {
			if r.Key != key {
				continue
			}
			switch r.Status {
			case Pending:
				err = s.finish(now, ev, r, Withdrawn, EvRequestWithdrawn, map[string]any{"by": "requester"})
			case Approved:
				err = s.finish(now, ev, r, Closed, EvGrantEnded, map[string]any{"by": "requester"})
			default:
				continue
			}
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return nil
	})
	return out, err
}

// Revoke ends one approved request, or all of them when code is empty.
// Commands that already run keep running.
func (s *Service) Revoke(code, by string) ([]*Request, error) {
	var out []*Request
	err := s.tx(func(now time.Time, ev *[]Event) error {
		rs, err := s.all()
		if err != nil {
			return err
		}
		for _, r := range rs {
			if r.Status != Approved || (code != "" && r.Code != code) {
				continue
			}
			if err := s.finish(now, ev, r, Revoked, EvGrantEnded, map[string]any{"by": by}); err != nil {
				return err
			}
			out = append(out, r)
		}
		return nil
	})
	return out, err
}

// Wait results, which are also the exit codes of "mma wait".
const (
	WaitApproved = 0
	WaitPending  = -1
	WaitRejected = 3
	WaitGone     = 4
)

// Poll reports the state of the caller's request code, or, when code is
// empty, of its pending request or else its newest one: approved and usable
// (0), still pending (-1), rejected (3), or gone: expired, withdrawn, ended or
// unknown (4).
func (s *Service) Poll(key, code string) (int, *Request, error) {
	rs, err := s.Mine(key)
	if err != nil {
		return 0, nil, err
	}
	var r *Request
	for _, x := range rs {
		if code == "" || x.Code == code {
			r = x
		}
		if code == "" && x.Status == Pending {
			r = x
			break
		}
	}
	if r == nil {
		return WaitGone, nil, nil
	}
	switch {
	case r.Status == Pending:
		return WaitPending, r, nil
	case r.Open(s.Now()):
		return WaitApproved, r, nil
	case r.Status == Rejected:
		return WaitRejected, r, nil
	}
	return WaitGone, r, nil
}

// AuthorizeExec checks that an open session of the caller allows argv in the
// working directory cwd, which must be the session's, and logs the command. It returns the session and argv with its program
// resolved; the caller then runs exactly that argv.
func (s *Service) AuthorizeExec(key string, argv []string, cwd string) (*Request, []string, error) {
	argv, err := CheckArgv(argv, s.Cfg.Path)
	if err != nil {
		return nil, nil, err
	}
	var out *Request
	err = s.tx(func(now time.Time, ev *[]Event) error {
		rs, err := s.all()
		if err != nil {
			return err
		}
		open, here := 0, 0
		for _, r := range rs {
			if r.Kind != Session || r.Key != key || !r.Open(now) {
				continue
			}
			open++
			if r.Cwd != cwd {
				continue
			}
			here++
			if r.Unscoped() || scope.AnyMatch(r.Allow, argv) {
				if !r.Unscoped() {
					// The program was checked at request time; check again,
					// its path may have changed since.
					if err := s.checkProgram(argv[0]); err != nil {
						return err
					}
				} else if err := s.checkSelf(argv[0]); err != nil {
					return err
				}
				out = r
				break
			}
		}
		if out == nil {
			if open == 0 {
				return fmt.Errorf("%w: there is no open session. Ask for one: mma session LABEL", ErrNoSession)
			}
			if here == 0 {
				return fmt.Errorf("%w: your open sessions were approved for another working directory; run mma exec from there (see: mma status)", ErrNoSession)
			}
			return fmt.Errorf("%w: %s matches none of the patterns of your open sessions (see: mma status)", ErrNoSession, scope.Command(argv))
		}
		if err := s.Audit.Write(now, EvCommandStarted, out, map[string]any{"argv": argv, "cwd": cwd}); err != nil {
			return err
		}
		*ev = append(*ev, Event{Event: EvCommandStarted, Time: now, Request: out, Argv: argv})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, argv, nil
}

func (s *Service) checkSelf(prog string) error {
	if s.Self == "" {
		return nil
	}
	if p, err := filepath.EvalSymlinks(prog); err == nil && p == s.Self {
		return invalid("mma cannot run itself")
	}
	return nil
}

// TakeOnce claims an approved one-shot request of the caller for running.
// It is marked used before anything runs, so it can run only once.
func (s *Service) TakeOnce(key, code string) (*Request, error) {
	var out *Request
	err := s.tx(func(now time.Time, ev *[]Event) error {
		r, err := s.load(code)
		if err != nil {
			return err
		}
		if r.Key != key {
			return fmt.Errorf("request %s was made by someone else", code)
		}
		if r.Kind != Once {
			return fmt.Errorf("request %s is a session; run commands in it with: mma exec COMMAND", code)
		}
		if !r.Open(now) {
			if r.Status == Pending {
				return fmt.Errorf("request %s is not approved yet; wait for it with: mma wait %s", code, code)
			}
			return fmt.Errorf("request %s is %s", code, r.Status)
		}
		if err := s.finish(now, ev, r, Used, EvGrantEnded, nil); err != nil {
			return err
		}
		out = r
		return nil
	})
	return out, err
}

// LogCommand records a command of a one-shot request. When it returns an
// error for command.started, the command must not run.
func (s *Service) LogCommand(event string, r *Request, argv []string, exit *int) error {
	extra := map[string]any{"argv": argv, "cwd": r.Cwd}
	if exit != nil {
		extra["exit"] = *exit
	}
	if err := s.Audit.Write(s.Now(), event, r, extra); err != nil {
		return err
	}
	s.runHooks(Event{Event: event, Time: s.Now(), Request: r, Argv: argv, Exit: exit})
	return nil
}
