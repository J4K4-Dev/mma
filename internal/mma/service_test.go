package mma

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/J4K4-Dev/mma/internal/identity"
)

type env struct {
	t     *testing.T
	svc   *Service
	now   time.Time
	bin   string
	agent identity.Identity
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docker", "systemctl", "untrusted", "mma"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{StateDir: filepath.Join(dir, "state"), Log: filepath.Join(dir, "audit.log"), Path: bin, ApproverKeys: filepath.Join(dir, "keys")}
	cfg.Defaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, now: time.Unix(1_800_000_000, 0), bin: bin}
	e.svc = &Service{
		Cfg:   cfg,
		Audit: Audit{Path: cfg.Log},
		Now:   func() time.Time { return e.now },
		Self:  filepath.Join(bin, "mma"),
		Trusted: func(p string) error {
			if filepath.Base(p) == "untrusted" {
				return errors.New("writable by the agent")
			}
			return nil
		},
	}
	e.agent = identity.Identity{UID: 1001, User: "agent", Attrs: []identity.Attr{{Kind: "amp-thread", Value: "T-00000000-0000-0000-0000-000000000001"}}}
	return e
}

func (e *env) path(name string) string { return filepath.Join(e.bin, name) }

func (e *env) create(in NewRequest) *Request {
	e.t.Helper()
	if in.Cwd == "" {
		in.Cwd = "/"
	}
	r, err := e.svc.Create(e.agent, in)
	if err != nil {
		e.t.Fatalf("create: %v", err)
	}
	return r
}

func (e *env) approve(r *Request, minutes int) {
	e.t.Helper()
	if _, err := e.svc.Decide(Decision{Code: r.Code, Hash: r.Hash, Approve: true, Minutes: minutes, By: "user root", ByUID: 0}); err != nil {
		e.t.Fatalf("approve: %v", err)
	}
}

func (e *env) audit() []map[string]any {
	e.t.Helper()
	f, err := os.Open(e.svc.Cfg.Log)
	if err != nil {
		e.t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := map[string]any{}
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			e.t.Fatalf("audit line %q: %v", sc.Text(), err)
		}
		out = append(out, m)
	}
	return out
}

func TestScopedSession(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Session, Label: "Restart and read logs", Minutes: 10,
		Allow: [][]string{{"docker", "restart", "*"}, {"docker", "logs", "--tail=*", "*"}}})
	if got := r.Allow[0][0]; got != e.path("docker") {
		t.Fatalf("pattern program resolved to %q", got)
	}
	key := e.agent.Key()

	// Pending: nothing runs.
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "restart", "web"}, "/"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("pending session allowed a command: %v", err)
	}
	e.approve(r, 0)

	_, argv, err := e.svc.AuthorizeExec(key, []string{"docker", "restart", "web"}, "/")
	if err != nil {
		t.Fatalf("allowed command refused: %v", err)
	}
	if argv[0] != e.path("docker") {
		t.Fatalf("argv[0] = %q, want the resolved path", argv[0])
	}
	for _, argv := range [][]string{
		{"docker", "rm", "web"},
		{"docker", "restart", "--help"},
		{"docker", "restart", "web", "other"},
		{"docker", "logs", "web"},
		{"systemctl", "restart", "web"},
	} {
		if _, _, err := e.svc.AuthorizeExec(key, argv, "/"); !errors.Is(err, ErrNoSession) {
			t.Errorf("%q: got %v, want ErrNoSession", argv, err)
		}
	}
	// Another caller, the same Unix user with a verified attribute, such as
	// a Tailscale peer, gets nothing.
	other := e.agent
	other.Attrs = []identity.Attr{{Kind: "tailscale", Value: "n123", Verified: true}}
	if _, _, err := e.svc.AuthorizeExec(other.Key(), []string{"docker", "restart", "web"}, "/"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("other verified caller used the session: %v", err)
	}

	// The session ends on time.
	e.now = e.now.Add(10*time.Minute - time.Second)
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "restart", "web"}, "/"); err != nil {
		t.Fatalf("one second before the end: %v", err)
	}
	e.now = e.now.Add(time.Second)
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "restart", "web"}, "/"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session still open at its end: %v", err)
	}
	if res, got, _ := e.svc.Poll(key, r.Code); res != WaitGone || got.Status != Ended {
		t.Fatalf("after the end: poll %d, status %s", res, got.Status)
	}

	var started int
	for _, l := range e.audit() {
		if l["event"] == EvCommandStarted {
			started++
		}
	}
	if started != 2 {
		t.Fatalf("audit log has %d command.started entries, want 2", started)
	}
}

func TestUnscopedSession(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Session, Label: "Upgrade packages"})
	if r.Minutes != 5 {
		t.Fatalf("default minutes = %d", r.Minutes)
	}
	if !strings.Contains(r.Describe(), "ANY command") {
		t.Fatalf("unscoped session not flagged:\n%s", r.Describe())
	}
	e.approve(r, 0)
	if _, _, err := e.svc.AuthorizeExec(e.agent.Key(), []string{"systemctl", "daemon-reload"}, "/"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.AuthorizeExec(e.agent.Key(), []string{"mma", "grant", "ok"}, "/"); err == nil {
		t.Fatal("unscoped session ran mma itself")
	}

	off := false
	e.svc.Cfg.AllowUnscoped = &off
	if _, err := e.svc.Create(e.agent, NewRequest{Kind: Session, Label: "x", Cwd: "/"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unscoped session allowed with allow_unscoped=false: %v", err)
	}
}

func TestOnce(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Once, Label: "Restart the Ente container", Commands: [][]string{{"docker", "restart", "ente-museum"}}, Cwd: "/srv"})
	key := e.agent.Key()
	desc := r.Describe()
	for _, want := range []string{"Restart the Ente container", e.path("docker") + " restart ente-museum", "/srv", r.Hash} {
		if !strings.Contains(desc, want) {
			t.Errorf("prompt lacks %q:\n%s", want, desc)
		}
	}
	if _, err := e.svc.TakeOnce(key, r.Code); err == nil {
		t.Fatal("ran before approval")
	}
	e.approve(r, 0)
	other := identity.Identity{UID: 1002, User: "other"}
	if _, err := e.svc.TakeOnce(other.Key(), r.Code); err == nil {
		t.Fatal("another caller ran it")
	}
	got, err := e.svc.TakeOnce(key, r.Code)
	if err != nil {
		t.Fatal(err)
	}
	if got.Commands[0][0] != e.path("docker") || got.Cwd != "/srv" {
		t.Fatalf("took %q in %s", got.Commands, got.Cwd)
	}
	if _, err := e.svc.TakeOnce(key, r.Code); err == nil {
		t.Fatal("ran twice")
	}
	// A one-shot request is not a session.
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "restart", "ente-museum"}, "/"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("one-shot approval opened a session: %v", err)
	}
}

func TestWarningRules(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.Warnings = []WarningRule{
		{Match: "docker volume rm **", Warning: "deletes the volume's data"},
		{Match: "docker * --privileged **", Warning: "privileged container"},
		{Match: "not-installed **", Warning: "never shown"},
	}
	if err := e.svc.Cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	once := e.create(NewRequest{Kind: Once, Label: "Clean up", Commands: [][]string{
		{"docker", "volume", "ls"},
		{"docker", "volume", "rm", "old"},
	}})
	docker := e.path("docker")
	want := "  runs   1. " + docker + " volume ls\n" +
		"         2. " + docker + " volume rm old\n" +
		"         ⚠ deletes the volume's data\n"
	if got := once.Scope(false); got != want {
		t.Fatalf("one-shot scope:\n%s\nwant:\n%s", got, want)
	}
	// Warnings change neither the hash nor what runs.
	c := *once
	c.Warnings = nil
	if c.ComputeHash() != once.Hash {
		t.Fatal("warnings change the hash")
	}
	e.approve(once, 0)
	if got, err := e.svc.TakeOnce(e.agent.Key(), once.Code); err != nil || fmt.Sprint(got.Commands) != fmt.Sprint(once.Commands) {
		t.Fatalf("took %q: %v", got.Commands, err)
	}

	// A rule applies to a pattern that allows a command it matches.
	session := e.create(NewRequest{Kind: Session, Label: "Docker work", Allow: [][]string{
		{"docker", "volume", "ls"},
		{"docker", "**"},
		{"docker", "volume", "rm", "*"},
		{"docker", "*"},
	}})
	wantW := [][]string{nil, {"deletes the volume's data", "privileged container"}, {"deletes the volume's data"}, nil}
	if fmt.Sprint(session.Warnings) != fmt.Sprint(wantW) {
		t.Fatalf("session warnings = %q, want %q", session.Warnings, wantW)
	}
	if !strings.Contains(session.Describe(), "\n         "+docker+" **\n         ⚠ deletes the volume's data\n         ⚠ privileged container\n") {
		t.Fatalf("warnings not under their pattern:\n%s", session.Describe())
	}

	// No rule, no warnings; unscoped sessions have no line to warn under.
	e.svc.Cfg.Warnings = nil
	if r := e.create(NewRequest{Kind: Once, Label: "x", Commands: [][]string{{"docker", "volume", "rm", "a"}}}); r.Warnings != nil {
		t.Fatalf("warnings without rules: %q", r.Warnings)
	}

	for name, rule := range map[string]WarningRule{
		"empty match":   {Match: " ", Warning: "x"},
		"empty warning": {Match: "docker", Warning: ""},
		"bad pattern":   {Match: "docker ** x", Warning: "x"},
		"control char":  {Match: "docker", Warning: "a\x1b[2Kb"},
	} {
		e.svc.Cfg.Warnings = []WarningRule{rule}
		if err := e.svc.Cfg.Validate(); err == nil {
			t.Errorf("%s: validated", name)
		}
	}
}

func TestOnceLapses(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Once, Label: "x", Commands: [][]string{{"docker", "ps"}}})
	e.approve(r, 0)
	e.now = e.now.Add(e.svc.Cfg.OnceTTL.Duration)
	if _, err := e.svc.TakeOnce(e.agent.Key(), r.Code); err == nil {
		t.Fatal("ran after once_ttl")
	}
	if _, got, _ := e.svc.Poll(e.agent.Key(), r.Code); got.Status != Lapsed {
		t.Fatalf("status %s, want lapsed", got.Status)
	}
}

func TestRequestValidation(t *testing.T) {
	e := newEnv(t)
	bad := map[string]NewRequest{
		"no label":           {Kind: Session},
		"blank label":        {Kind: Session, Label: "   "},
		"escape in label":    {Kind: Session, Label: "ok\x1b[2K"},
		"bidi in label":      {Kind: Session, Label: "Restart \u202enigol"},
		"zero width label":   {Kind: Session, Label: "a\u200bb"},
		"long label":         {Kind: Session, Label: strings.Repeat("a", MaxLabel+1)},
		"too long session":   {Kind: Session, Label: "x", Minutes: 31},
		"negative minutes":   {Kind: Session, Label: "x", Minutes: -1},
		"unknown program":    {Kind: Session, Label: "x", Allow: [][]string{{"nope", "*"}}},
		"relative program":   {Kind: Session, Label: "x", Allow: [][]string{{"./docker", "*"}}},
		"wildcard program":   {Kind: Session, Label: "x", Allow: [][]string{{"/usr/bin/*"}}},
		"untrusted program":  {Kind: Session, Label: "x", Allow: [][]string{{"untrusted"}}},
		"mma itself":         {Kind: Session, Label: "x", Allow: [][]string{{"mma", "**"}}},
		"session commands":   {Kind: Session, Label: "x", Commands: [][]string{{"docker"}}},
		"once without cmd":   {Kind: Once, Label: "x"},
		"once with patterns": {Kind: Once, Label: "x", Commands: [][]string{{"docker"}}, Allow: [][]string{{"docker"}}},
		"once untrusted":     {Kind: Once, Label: "x", Commands: [][]string{{"untrusted"}}},
		"once mma":           {Kind: Once, Label: "x", Commands: [][]string{{"mma", "grant", "ok"}}},
		"once NUL":           {Kind: Once, Label: "x", Commands: [][]string{{"docker", "a\x00b"}}},
		"once empty":         {Kind: Once, Label: "x", Commands: [][]string{{}}},
		"unknown kind":       {Kind: "root", Label: "x"},
	}
	for name, in := range bad {
		in.Cwd = "/"
		if _, err := e.svc.Create(e.agent, in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
	if _, err := e.svc.Create(e.agent, NewRequest{Kind: Once, Label: "x", Commands: [][]string{{"docker"}}, Cwd: "rel"}); err == nil {
		t.Error("relative cwd accepted")
	}
}

func TestDecisionPath(t *testing.T) {
	e := newEnv(t)
	key := e.agent.Key()
	r := e.create(NewRequest{Kind: Session, Label: "x", Allow: [][]string{{"docker", "ps"}}})

	// The agent's own Unix user can never decide.
	if _, err := e.svc.Decide(Decision{Code: r.Code, Hash: r.Hash, Approve: true, ByUID: e.agent.UID}); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	// An approval names the hash of what was shown.
	if _, err := e.svc.Decide(Decision{Code: r.Code, Hash: "sha256:00", Approve: true, ByUID: 0}); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("wrong hash: %v", err)
	}
	if _, err := e.svc.Decide(Decision{Code: r.Code, Hash: r.Hash, Approve: true, Minutes: 31, ByUID: 0}); err == nil {
		t.Fatal("approver extended beyond max_session")
	}
	if res, _, _ := e.svc.Poll(key, ""); res != WaitPending {
		t.Fatalf("poll after refused decisions = %d, want pending", res)
	}

	// A new request replaces the caller's pending one.
	r2 := e.create(NewRequest{Kind: Session, Label: "y", Allow: [][]string{{"docker", "ps"}}})
	if res, got, _ := e.svc.Poll(key, r.Code); res != WaitGone || got.Status != Withdrawn {
		t.Fatalf("replaced request: poll %d status %s", res, got.Status)
	}
	if _, err := e.svc.Decide(Decision{Code: r.Code, Hash: r.Hash, Approve: true, ByUID: 0}); err == nil {
		t.Fatal("approved a withdrawn request")
	}

	if _, err := e.svc.Decide(Decision{Code: r2.Code, Hash: r2.Hash, Approve: false, ByUID: 0, By: "user root", Reason: "no\x1b"}); err != nil {
		t.Fatal(err)
	}
	if res, got, _ := e.svc.Poll(key, ""); res != WaitRejected || got.Reason != "no" {
		t.Fatalf("rejected: poll %d reason %q", res, got.Reason)
	}
	if _, err := e.svc.Decide(Decision{Code: r2.Code, Hash: r2.Hash, Approve: true, ByUID: 0}); err == nil {
		t.Fatal("approved a rejected request")
	}

	// A request that nobody answers expires.
	r3 := e.create(NewRequest{Kind: Session, Label: "z"})
	e.now = e.now.Add(e.svc.Cfg.RequestTTL.Duration)
	if res, got, _ := e.svc.Poll(key, r3.Code); res != WaitGone || got.Status != Expired {
		t.Fatalf("expired: poll %d status %s", res, got.Status)
	}
	if _, err := e.svc.Decide(Decision{Code: r3.Code, Hash: r3.Hash, Approve: true, ByUID: 0}); err == nil {
		t.Fatal("approved an expired request")
	}
	// Finished requests are forgotten after Keep.
	e.now = e.now.Add(Keep)
	if res, got, _ := e.svc.Poll(key, r3.Code); res != WaitGone || got != nil {
		t.Fatalf("old request still on record: %d %v", res, got)
	}
}

func TestCloseAndRevoke(t *testing.T) {
	e := newEnv(t)
	key := e.agent.Key()
	r := e.create(NewRequest{Kind: Session, Label: "x"})
	e.approve(r, 0)
	if _, err := e.svc.Close(identity.Identity{UID: 1002}.Key()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "ps"}, "/"); err != nil {
		t.Fatalf("another caller's close ended the session: %v", err)
	}
	if rs, _ := e.svc.Close(key); len(rs) != 1 || rs[0].Status != Closed {
		t.Fatalf("close: %v", rs)
	}
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "ps"}, "/"); !errors.Is(err, ErrNoSession) {
		t.Fatal("closed session still open")
	}

	r = e.create(NewRequest{Kind: Session, Label: "y"})
	e.approve(r, 0)
	if rs, _ := e.svc.Revoke("", "user root"); len(rs) != 1 {
		t.Fatalf("revoke: %v", rs)
	}
	if res, got, _ := e.svc.Poll(key, r.Code); res != WaitGone || got.Status != Revoked {
		t.Fatalf("revoked: %d %s", res, got.Status)
	}
}

func TestHashCoversWhatIsShown(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Once, Label: "Restart", Commands: [][]string{{"docker", "restart", "a"}}})
	if r.ComputeHash() != r.Hash {
		t.Fatal("hash does not recompute")
	}
	for name, mutate := range map[string]func(*Request){
		"label":   func(x *Request) { x.Label = "Restart b" },
		"command": func(x *Request) { x.Commands[0][2] = "b" },
		"cwd":     func(x *Request) { x.Cwd = "/tmp" },
		"caller":  func(x *Request) { x.Key = "uid=0" },
		"kind":    func(x *Request) { x.Kind = Session },
	} {
		b, _ := json.Marshal(r)
		var c Request
		_ = json.Unmarshal(b, &c)
		mutate(&c)
		if c.ComputeHash() == r.Hash {
			t.Errorf("changing the %s keeps the hash", name)
		}
	}
}

func TestSignedDecision(t *testing.T) {
	e := newEnv(t)
	keys := e.svc.Cfg.ApproverKeys
	if err := os.Mkdir(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	if err := os.WriteFile(filepath.Join(keys, "phone.pub"), []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, agentKey, _ := ed25519.GenerateKey(nil)

	r := e.create(NewRequest{Kind: Session, Label: "x"})
	d := SignedDecision{Code: r.Code, Hash: r.Hash, Decision: "approve", Minutes: 3, Approver: "phone"}

	forged := d
	forged.Sign(agentKey)
	if _, err := e.svc.DecideSigned(forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("signature of another key: %v", err)
	}
	tampered := d
	tampered.Sign(priv)
	tampered.Minutes = 30
	if _, err := e.svc.DecideSigned(tampered); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("changed minutes after signing: %v", err)
	}
	for _, name := range []string{"../phone", "nope"} {
		x := d
		x.Approver = name
		x.Sign(priv)
		if _, err := e.svc.DecideSigned(x); err == nil {
			t.Fatalf("approver %q accepted", name)
		}
	}

	d.Sign(priv)
	got, err := e.svc.DecideSigned(d)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != Approved || got.DecidedBy != "key phone" || got.Minutes != 3 {
		t.Fatalf("decided %+v", got)
	}
	// The same signature does not work twice, nor on another request.
	if _, err := e.svc.DecideSigned(d); err == nil {
		t.Fatal("replayed on the same request")
	}
	r2 := e.create(NewRequest{Kind: Session, Label: "x"})
	replay := d
	replay.Code = r2.Code
	if _, err := e.svc.DecideSigned(replay); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("replayed on another request: %v", err)
	}
	replay.Hash = r2.Hash
	if _, err := e.svc.DecideSigned(replay); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("replayed with the new hash: %v", err)
	}
}

func TestCheckApprover(t *testing.T) {
	cfg := &Config{Approvers: []string{"0"}}
	if _, err := CheckApprover(cfg, 0, 0, ""); err != nil {
		t.Fatalf("root: %v", err)
	}
	if _, err := CheckApprover(cfg, 0, 0, "0"); err != nil {
		t.Fatalf("root through sudo: %v", err)
	}
	// The agent reaches the root side through its sudoers entry: euid 0,
	// SUDO_UID is the agent.
	if _, err := CheckApprover(cfg, 0, 0, "1001"); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("agent through sudo: %v", err)
	}
	if _, err := CheckApprover(cfg, 1001, 1001, ""); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("agent without sudo: %v", err)
	}
	if _, err := CheckApprover(cfg, 0, 0, "x"); err == nil {
		t.Fatal("bad SUDO_UID accepted")
	}
	cfg.Approvers = []string{"1500"}
	if uid, err := CheckApprover(cfg, 0, 0, "1500"); err != nil || uid != 1500 {
		t.Fatalf("listed approver: %d %v", uid, err)
	}
	if _, err := CheckApprover(cfg, 0, 0, ""); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("root not listed: %v", err)
	}
}

func TestAuditFailureStops(t *testing.T) {
	e := newEnv(t)
	e.svc.Audit.Path = filepath.Join(t.TempDir(), "missing", "audit.log")
	if _, err := e.svc.Create(e.agent, NewRequest{Kind: Session, Label: "x", Cwd: "/"}); err == nil {
		t.Fatal("request stored without an audit entry")
	}
	if rs, _ := e.svc.List(); len(rs) != 0 {
		t.Fatalf("request on record without an audit entry: %v", rs)
	}
}

// A root-owned symlink must not vouch for the file it points at
// (MMA-PROG-SYMLINK): /dev/stdin and /proc/self/fd/0 are root's links to the
// caller's standard input.
func TestCheckTrustedResolvesLinks(t *testing.T) {
	if err := CheckTrusted("/dev/stdin"); err == nil {
		t.Error("/dev/stdin passed as trusted")
	}
	// /proc/self/fd is owned by the process's user; accept it as well, so
	// that only the link check can refuse the path when not run as root.
	me := uint32(os.Getuid())
	if err := checkTrusted("/proc/self/fd/0", func(uid uint32) bool { return uid == 0 || uid == me }); err == nil {
		t.Error("/proc/self/fd/0 passed as trusted")
	}
	if err := CheckTrusted("/usr/bin/env"); err != nil {
		t.Errorf("a root program refused: %v", err)
	}
}

// The approver sees, the hash covers and MMA runs the real file behind a
// symlink, not the link.
func TestProgramSymlinkResolved(t *testing.T) {
	e := newEnv(t)
	if err := os.Symlink(e.path("docker"), e.path("link")); err != nil {
		t.Fatal(err)
	}
	r := e.create(NewRequest{Kind: Once, Label: "x", Commands: [][]string{{"link", "ps"}}})
	if got := r.Commands[0][0]; got != e.path("docker") {
		t.Fatalf("program stored as %q, want the link's target", got)
	}
	s := e.create(NewRequest{Kind: Session, Label: "x", Allow: [][]string{{e.path("link"), "ps"}}})
	if got := s.Allow[0][0]; got != e.path("docker") {
		t.Fatalf("pattern program stored as %q, want the link's target", got)
	}
	for _, prog := range []string{"/proc/self/fd/0", "/dev/stdin", "/proc/self/exe"} {
		if _, err := e.svc.Create(e.agent, NewRequest{Kind: Once, Label: "x", Commands: [][]string{{prog}}, Cwd: "/"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", prog, err)
		}
	}
}

// A session is bound to the directory it was asked from: make, git and the
// like run files from their working directory, so an approval for "make" in
// /srv/app must not run "make" in the agent's own directory (MMA-CWD-WARN).
func TestSessionCwdBound(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Session, Label: "x", Allow: [][]string{{"docker", "ps"}}, Cwd: "/srv/app"})
	if r.Cwd != "/srv/app" || !strings.Contains(r.Describe(), "/srv/app") {
		t.Fatalf("session cwd %q not shown:\n%s", r.Cwd, r.Describe())
	}
	c := *r
	c.Cwd = "/home/agent"
	if c.ComputeHash() == r.Hash {
		t.Fatal("the hash does not cover the session's cwd")
	}
	e.approve(r, 0)
	key := e.agent.Key()
	if _, _, err := e.svc.AuthorizeExec(key, []string{"docker", "ps"}, "/home/agent"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("ran in another directory: %v", err)
	}
	got, _, err := e.svc.AuthorizeExec(key, []string{"docker", "ps"}, "/srv/app")
	if err != nil || got.Cwd != "/srv/app" {
		t.Fatalf("in the session's directory: %v", err)
	}
	if _, err := e.svc.Create(e.agent, NewRequest{Kind: Session, Label: "x", Cwd: "rel"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("relative session cwd: %v", err)
	}
}

// Self-declared values are labels, not identity (MMA-THREAD-SPOOF): a process
// of the same Unix user that declares another thread is the same caller, and
// one that declares the victim's thread gets nothing it could not get anyway.
// Only verified attributes keep callers apart.
func TestSelfDeclaredIsNotIdentity(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Session, Label: "x", Allow: [][]string{{"docker", "ps"}}})
	e.approve(r, 0)
	spoof := identity.Identity{UID: e.agent.UID, User: "agent", Attrs: []identity.Attr{{Kind: "amp-thread", Value: "T-00000000-0000-0000-0000-000000000002"}, {Kind: "label", Value: "bot"}}}
	if spoof.Key() != e.agent.Key() || spoof.Key() != "uid=1001" {
		t.Fatalf("self-declared values are in the key: %q vs %q", spoof.Key(), e.agent.Key())
	}
	verified := identity.Identity{UID: e.agent.UID, Attrs: []identity.Attr{{Kind: "tailscale", Value: "n1", Verified: true}}}
	if _, _, err := e.svc.AuthorizeExec(verified.Key(), []string{"docker", "ps"}, "/"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("a verified caller used an unverified caller's session: %v", err)
	}
	// Declaring other values does not give a caller more pending requests:
	// it cannot fill max_pending and lock other callers out.
	for i := 0; i < e.svc.Cfg.MaxPending+1; i++ {
		e.agent.Attrs = []identity.Attr{{Kind: "label", Value: fmt.Sprintf("bot%d", i)}}
		e.create(NewRequest{Kind: Session, Label: "x"})
	}
	if _, err := e.svc.Create(verified, NewRequest{Kind: Session, Label: "x", Cwd: "/"}); err != nil {
		t.Fatalf("another caller locked out: %v", err)
	}
}

// The state decides what runs as root, so a state_dir that someone other than
// root could change is refused before anything is read or written
// (MMA-STATE-DIR-TRUST).
func TestStateDirTrusted(t *testing.T) {
	e := newEnv(t)
	checked := map[string]bool{}
	e.svc.Trusted = func(p string) error {
		checked[p] = true
		if p == e.svc.Cfg.StateDir {
			return errors.New("writable by the agent")
		}
		return nil
	}
	if _, err := e.svc.Create(e.agent, NewRequest{Kind: Session, Label: "x", Cwd: "/"}); err == nil {
		t.Fatal("request stored in an untrusted state directory")
	}
	if _, err := os.Stat(e.svc.Cfg.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("untrusted state directory was created: %v", err)
	}
	e.svc.Trusted = func(p string) error { checked[p] = true; return nil }
	e.create(NewRequest{Kind: Session, Label: "x"})
	for _, p := range []string{e.svc.Cfg.StateDir, filepath.Join(e.svc.Cfg.StateDir, "requests"), filepath.Join(e.svc.Cfg.StateDir, ".lock")} {
		if !checked[p] {
			t.Errorf("%s was not checked", p)
		}
	}
}

// Requests that MMA before 25a2d23 saved, with "warnings" as a list of
// strings, still load: one unreadable file would fail every command.
func TestOldWarningsLoad(t *testing.T) {
	e := newEnv(t)
	r := e.create(NewRequest{Kind: Once, Label: "x", Commands: [][]string{{"docker", "ps"}}})
	p := filepath.Join(e.svc.Cfg.StateDir, "requests", r.Code+".json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), "{", `{"warnings": ["/usr/bin/docker ps: old warning"],`, 1))
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.List(); err != nil {
		t.Fatal(err)
	}
}
