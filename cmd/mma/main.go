// Command mma ("May my agent?") lets an agent ask a human for root.
//
// The agent runs it as its own user; mma then runs itself again through
// "sudo -n", and the root side decides whether the command may run. See the
// README for the full usage.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/J4K4-Dev/mma/internal/identity"
	"github.com/J4K4-Dev/mma/internal/mma"
	"github.com/J4K4-Dev/mma/internal/scope"
)

const usage = `usage, agent side (runs itself through sudo when not root):
  mma session [-m MINUTES] [--allow PATTERN]... LABEL...
                               ask for a root session; without --allow any command is allowed
  mma once LABEL... -- COMMAND [ARG...]
                               ask to run one exact command once
  mma request --json           ask with a JSON request on standard input (several commands)
  mma wait [CODE]              block until approved (0), rejected (3) or gone (4)
  mma status                   your requests and sessions
  mma exec [--keep-env] COMMAND [ARG...]
                               run a command as root in your open session
  mma run CODE                 run an approved one-shot request
  mma close                    end your sessions, withdraw your pending request

usage, approver side (root, or a user listed in approvers through sudo):
  mma grant                    pending requests and open grants
  mma grant show CODE [--json] what a request asks for
  mma grant ok [CODE] [MINUTES] [--hash HASH]
                               approve; asks for confirmation, or needs --hash when not on a terminal
  mma grant no [CODE] [REASON...]
  mma grant revoke [CODE]      end one approved request, or all of them
  mma grant log [LINES]        the audit log (default 40 lines)
  mma decide                   apply a signed decision (JSON on standard input); anyone may submit one

tools (not through sudo):
  mma keygen NAME              write NAME.key (private) and NAME.pub for an approver key
  mma sign KEYFILE NAME approve|reject [MINUTES]
                               sign a decision for the request or event JSON on standard input
  mma check-config             validate the configuration

global flags, before the subcommand:
  --thread T-...   Amp thread ID (default: $AMP_THREAD_ID or $AMP_CURRENT_THREAD_ID)
  --as LABEL       a name for the agent (default: $MMA_AGENT)
  --config PATH    configuration (root only, not through sudo; default /etc/mma/config.toml)
`

type exitErr struct {
	code int
	err  error
}

func (e exitErr) Error() string { return e.err.Error() }

func fail(code int, format string, a ...any) error {
	return exitErr{code, fmt.Errorf(format, a...)}
}

func main() {
	err := run(os.Args[1:])
	if err == nil {
		return
	}
	var ee exitErr
	code := 1
	if errors.As(err, &ee) {
		code = ee.code
	} else if errors.Is(err, mma.ErrNoSession) {
		code = 77
	}
	if err.Error() != "" {
		fmt.Fprintln(os.Stderr, "mma:", err)
	}
	os.Exit(code)
}

type globals struct {
	thread, as, config, envFile string
}

func run(args []string) error {
	g := globals{
		thread: firstNonEmpty(os.Getenv("AMP_THREAD_ID"), os.Getenv("AMP_CURRENT_THREAD_ID")),
		as:     os.Getenv("MMA_AGENT"),
		config: mma.DefaultConfigPath,
	}
	configSet := false
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		if len(args) < 2 {
			return fail(2, "%s needs a value\n%s", args[0], usage)
		}
		switch args[0] {
		case "--thread":
			g.thread = args[1]
		case "--as":
			g.as = args[1]
		case "--config":
			g.config, configSet = args[1], true
		case "--env-file":
			g.envFile = args[1]
		default:
			return fail(2, "unknown flag %s\n%s", args[0], usage)
		}
		args = args[2:]
	}
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" {
		fmt.Print(usage)
		return nil
	}
	cmd, rest := args[0], args[1:]

	// Through sudo, the caller is the agent or an approver. Only the agent's
	// subcommands and the approver's grant and decide run as root; the tools
	// would write and read files as root for the caller.
	if os.Getenv("SUDO_UID") != "" && !sudoCommands[cmd] {
		return fail(2, "%s is not allowed through sudo; run it as yourself, or as root without sudo", cmd)
	}
	switch cmd {
	case "keygen":
		return keygen(rest)
	case "sign":
		return sign(rest)
	}
	if os.Geteuid() != 0 {
		return viaSudo(g, cmd, rest)
	}
	if configSet && os.Getenv("SUDO_UID") != "" {
		return fail(2, "--config is not allowed through sudo")
	}
	if err := mma.CheckTrusted(g.config); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	cfg, err := mma.LoadConfig(g.config)
	if err != nil {
		return err
	}
	os.Setenv("PATH", cfg.Path)
	if err := os.MkdirAll(filepath.Dir(cfg.Log), 0o700); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	if err := mma.CheckTrusted(cfg.Log); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	svc := mma.New(cfg)

	switch cmd {
	case "grant":
		return grant(svc, cfg, rest)
	case "decide":
		return decide(svc)
	case "check-config":
		fmt.Println("configuration ok")
		return nil
	case "session", "once", "request", "wait", "status", "exec", "run", "close":
	default:
		return fail(2, "unknown command %s\n%s", cmd, usage)
	}

	uid, err := mma.CallerUID(os.Getuid(), os.Getenv("SUDO_UID"))
	if err != nil {
		return err
	}
	id, err := identity.Resolve(identity.Caller{
		UID: uid, PID: os.Getppid(),
		Declared: map[string]string{"amp-thread": g.thread, "label": g.as},
	}, providers(cfg))
	if err != nil {
		return err
	}
	key := id.Key()
	switch cmd {
	case "session", "once", "request":
		return request(svc, cfg, id, cmd, rest)
	case "wait":
		return wait(svc, key, rest)
	case "status":
		return status(svc, key)
	case "close":
		return closeAll(svc, key)
	case "run":
		return runOnce(svc, cfg, key, rest)
	default: // exec
		return execSession(svc, cfg, uid, g.envFile, key, rest)
	}
}

// sudoCommands are the subcommands that may run through sudo.
var sudoCommands = map[string]bool{
	"session": true, "once": true, "request": true, "wait": true, "status": true,
	"exec": true, "run": true, "close": true, "grant": true, "decide": true,
}

func firstNonEmpty(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

// viaSudo runs this command again as root. sudo drops the environment, so
// the self-declared values go along as flags.
func viaSudo(g globals, cmd string, rest []string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	sudo, err := exec.LookPath("sudo")
	if err != nil {
		return fmt.Errorf("sudo not found: %w", err)
	}
	argv := []string{"sudo"}
	if cmd != "grant" { // an approver may have to type a password; the agent may not
		argv = append(argv, "-n")
	}
	argv = append(argv, self)
	if cmd != "grant" && cmd != "decide" && g.thread != "" {
		argv = append(argv, "--thread", g.thread)
	}
	if cmd != "grant" && cmd != "decide" && g.as != "" {
		argv = append(argv, "--as", g.as)
	}
	if cmd == "exec" && len(rest) > 0 && rest[0] == "--keep-env" {
		f, err := writeEnvFile()
		if err != nil {
			return err
		}
		argv = append(argv, "--env-file", f)
		rest = rest[1:]
	}
	argv = append(argv, cmd)
	argv = append(argv, rest...)
	return syscall.Exec(sudo, argv, os.Environ())
}

// writeEnvFile writes this process's environment to a private file that the
// root side reads and deletes. Command-line arguments would end up in logs.
func writeEnvFile() (string, error) {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(dir, "mma-env-")
	if err != nil {
		return "", err
	}
	defer f.Close()
	for _, e := range os.Environ() {
		if _, err := f.WriteString(e + "\x00"); err != nil {
			os.Remove(f.Name())
			return "", err
		}
	}
	return f.Name(), nil
}

func providers(cfg *mma.Config) []identity.Provider {
	proc := identity.Proc{Root: "/proc"}
	var out []identity.Provider
	for _, name := range cfg.Identity {
		switch name {
		case "tailscale":
			var re *regexp.Regexp
			if cfg.Tailscale.AmpThreadHostname != "" {
				re = regexp.MustCompile(cfg.Tailscale.AmpThreadHostname)
			}
			out = append(out, identity.Tailscale{
				Proc:           proc,
				TailscaledPID:  func() int { return identity.UnitMainPID("tailscaled") },
				Tailscaled:     cfg.Tailscale.Tailscaled,
				Whois:          identity.TailscaleWhois,
				ThreadHostname: re,
			})
		case "unit":
			out = append(out, identity.Unit{Units: cfg.Units, Proc: proc, MainPID: identity.UnitMainPID})
		case "amp-thread":
			out = append(out, identity.AmpThread{})
		case "label":
			out = append(out, identity.Label{})
		}
	}
	return out
}

func request(svc *mma.Service, cfg *mma.Config, id identity.Identity, cmd string, args []string) error {
	var in mma.NewRequest
	switch {
	case len(args) > 0 && args[0] == "--json":
		if len(args) != 1 {
			return fail(2, "--json takes no other arguments")
		}
		dec := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return fail(2, "request JSON: %v", err)
		}
		if cmd != "request" && string(in.Kind) != cmd {
			return fail(2, "this JSON asks for kind %q; use: mma request --json", in.Kind)
		}
	case cmd == "session":
		in.Kind = mma.Session
		for len(args) > 0 && strings.HasPrefix(args[0], "-") {
			if len(args) < 2 {
				return fail(2, "%s needs a value", args[0])
			}
			switch args[0] {
			case "-m", "--minutes":
				n, err := strconv.Atoi(args[1])
				if err != nil {
					return fail(2, "minutes must be a number")
				}
				in.Minutes = n
			case "--allow":
				in.Allow = append(in.Allow, scope.Parse(args[1]))
			default:
				return fail(2, "unknown flag %s\n%s", args[0], usage)
			}
			args = args[2:]
		}
		in.Label = strings.Join(args, " ")
	case cmd == "once":
		in.Kind = mma.Once
		i := 0
		for i < len(args) && args[i] != "--" {
			i++
		}
		if i == len(args) || i+1 == len(args) {
			return fail(2, "usage: mma once LABEL... -- COMMAND [ARG...]")
		}
		in.Label = strings.Join(args[:i], " ")
		in.Commands = [][]string{args[i+1:]}
	default:
		return fail(2, "usage: mma request --json")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	in.Cwd = cwd
	r, err := svc.Create(id, in)
	if err != nil {
		return err
	}
	fmt.Print(r.Describe())
	hint := strings.ReplaceAll(cfg.ApproveHint, "{code}", r.Code)
	fmt.Printf("An approver approves it with: %s\n", hint)
	fmt.Printf("It expires in %s. Wait for the answer with: mma wait %s\n", cfg.RequestTTL.Duration, r.Code)
	if r.Kind == mma.Once {
		fmt.Printf("Then run it with: mma run %s\n", r.Code)
	}
	return nil
}

func wait(svc *mma.Service, key string, args []string) error {
	code := ""
	if len(args) > 1 {
		return fail(2, "usage: mma wait [CODE]")
	}
	if len(args) == 1 {
		code = args[0]
	}
	for {
		res, r, err := svc.Poll(key, code)
		if err != nil {
			return err
		}
		switch res {
		case mma.WaitPending:
			code = r.Code
			time.Sleep(time.Second)
			continue
		case mma.WaitApproved:
			fmt.Printf("request %s approved by %s: %s\n", r.Code, r.DecidedBy, timeLeft(r, svc.Now()))
			return nil
		case mma.WaitRejected:
			msg := fmt.Sprintf("request %s was rejected by %s", r.Code, r.DecidedBy)
			if r.Reason != "" {
				msg += ": " + r.Reason
			}
			return exitErr{mma.WaitRejected, errors.New(msg)}
		default:
			if r == nil {
				return exitErr{mma.WaitGone, errors.New("no request of yours is on record")}
			}
			return exitErr{mma.WaitGone, fmt.Errorf("request %s is %s", r.Code, r.Status)}
		}
	}
}

func timeLeft(r *mma.Request, now time.Time) string {
	left := time.Unix(r.Until, 0).Sub(now).Truncate(time.Second)
	if r.Kind == mma.Once {
		return fmt.Sprintf("run it within %s with: mma run %s", left, r.Code)
	}
	return fmt.Sprintf("session open for %s; run commands with: mma exec COMMAND", left)
}

func status(svc *mma.Service, key string) error {
	rs, err := svc.Mine(key)
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		fmt.Println("no requests and no sessions")
		return nil
	}
	now := svc.Now()
	for _, r := range rs {
		line := fmt.Sprintf("%s %s %s: %q", r.Code, r.Kind, r.Status, r.Label)
		if r.Open(now) {
			line += ", " + timeLeft(r, now)
		}
		fmt.Println(line)
		if r.Status == mma.Approved && r.Kind == mma.Session {
			if r.Unscoped() {
				fmt.Println("    allows any command")
			}
			for _, p := range r.Allow {
				fmt.Println("    allows " + p.String())
			}
		}
	}
	return nil
}

func closeAll(svc *mma.Service, key string) error {
	rs, err := svc.Close(key)
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		fmt.Println("nothing to close")
	}
	for _, r := range rs {
		fmt.Printf("%s %s\n", r.Code, r.Status)
	}
	return nil
}

// childEnv is the environment for commands run as root: what sudo passed
// (sudo resets it), with MMA's PATH.
func childEnv(cfg *mma.Config, extra []string) []string {
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "PATH=") {
			env = append(env, e)
		}
	}
	env = append(env, extra...)
	return append(env, "PATH="+cfg.Path)
}

func runOnce(svc *mma.Service, cfg *mma.Config, key string, args []string) error {
	if len(args) != 1 {
		return fail(2, "usage: mma run CODE")
	}
	r, err := svc.TakeOnce(key, args[0])
	if err != nil {
		return err
	}
	if err := os.Chdir(r.Cwd); err != nil {
		return err
	}
	env := childEnv(cfg, nil)
	if len(r.Commands) == 1 {
		if err := svc.LogCommand(mma.EvCommandStarted, r, r.Commands[0], nil); err != nil {
			return err
		}
		return syscall.Exec(r.Commands[0][0], r.Commands[0], env)
	}
	for _, argv := range r.Commands {
		if err := svc.LogCommand(mma.EvCommandStarted, r, argv, nil); err != nil {
			return err
		}
		code := runChild(argv, env)
		_ = svc.LogCommand(mma.EvCommandFinished, r, argv, &code)
		if code != 0 {
			return exitErr{code, errors.New("")}
		}
	}
	return nil
}

func execSession(svc *mma.Service, cfg *mma.Config, uid int, envFile, key string, args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return fail(2, "usage: mma exec [--keep-env] COMMAND [ARG...]")
	}
	var extra []string
	if envFile != "" {
		var err error
		if extra, err = readEnvFile(envFile, uid); err != nil {
			return err
		}
	}
	cwd, _ := os.Getwd()
	_, argv, err := svc.AuthorizeExec(key, args, cwd)
	if err != nil {
		return err
	}
	return syscall.Exec(argv[0], argv, childEnv(cfg, extra))
}

// readEnvFile reads and deletes the file --keep-env wrote. It must be a
// regular file of the calling user, so it cannot point at a root file.
func readEnvFile(path string, uid int) ([]string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("--keep-env: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || int(st.Uid) != uid || fi.Size() > 1<<20 {
		return nil, errors.New("--keep-env: the environment file is not a regular file of yours")
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	os.Remove(path)
	return mma.FilterEnv(strings.Split(string(b), "\x00")), nil
}

// runChild runs one command with this process's stdio and forwards the
// signals a terminal or supervisor sends. It returns the exit code, or 128
// plus the signal number when the command was killed.
func runChild(argv, env []string) int {
	c := exec.Command(argv[0], argv[1:]...)
	c.Args = argv
	c.Env = env
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	stop := forwardSignals(c)
	err := c.Run()
	stop()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	fmt.Fprintln(os.Stderr, "mma:", err)
	return 127
}

func grant(svc *mma.Service, cfg *mma.Config, args []string) error {
	uid, err := mma.CheckApprover(cfg, os.Geteuid(), os.Getuid(), os.Getenv("SUDO_UID"))
	if err != nil {
		return err
	}
	by := "user " + identity.UserName(uid)
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "", "list":
		return grantList(svc)
	case "show":
		if len(args) < 1 || len(args) > 2 || (len(args) == 2 && args[1] != "--json") {
			return fail(2, "usage: mma grant show CODE [--json]")
		}
		r, err := svc.Get(args[0])
		if err != nil {
			return err
		}
		if len(args) == 2 {
			return json.NewEncoder(os.Stdout).Encode(r)
		}
		fmt.Print(r.Describe())
		return nil
	case "ok":
		var hash, code, minutes string
		var pos []string
		for i := 0; i < len(args); i++ {
			if args[i] == "--hash" && i+1 < len(args) {
				hash = args[i+1]
				i++
				continue
			}
			pos = append(pos, args[i])
		}
		if len(pos) > 2 {
			return fail(2, "usage: mma grant ok [CODE] [MINUTES] [--hash HASH]")
		}
		if len(pos) > 0 && mma.ValidCode(pos[0]) {
			code, pos = pos[0], pos[1:]
		}
		if len(pos) == 1 {
			minutes = pos[0]
		} else if len(pos) > 1 {
			return fail(2, "usage: mma grant ok [CODE] [MINUTES] [--hash HASH]")
		}
		r, err := pick(svc, code)
		if err != nil {
			return err
		}
		fmt.Print(r.Describe())
		if hash == "" {
			if !isTerminal(os.Stdin) {
				return fail(2, "not on a terminal: confirm with --hash %s", r.Hash)
			}
			if !confirm(fmt.Sprintf("Approve %s? Type yes: ", r.Code)) {
				return fail(1, "not approved")
			}
			hash = r.Hash
		}
		m := 0
		if minutes != "" {
			if m, err = strconv.Atoi(minutes); err != nil {
				return fail(2, "MINUTES must be a number")
			}
		}
		r, err = svc.Decide(mma.Decision{Code: r.Code, Hash: hash, Approve: true, Minutes: m, By: by, ByUID: uid})
		if err != nil {
			return err
		}
		fmt.Printf("Approved %s until %s UTC.\n", r.Code, time.Unix(r.Until, 0).UTC().Format("15:04:05"))
		return nil
	case "no":
		code := ""
		if len(args) > 0 && mma.ValidCode(args[0]) {
			code, args = args[0], args[1:]
		}
		r, err := pick(svc, code)
		if err != nil {
			return err
		}
		if _, err := svc.Decide(mma.Decision{Code: r.Code, Hash: r.Hash, Approve: false, By: by, ByUID: uid, Reason: strings.Join(args, " ")}); err != nil {
			return err
		}
		fmt.Printf("Rejected %s.\n", r.Code)
		return nil
	case "revoke":
		code := ""
		if len(args) > 1 {
			return fail(2, "usage: mma grant revoke [CODE]")
		}
		if len(args) == 1 {
			code = args[0]
		}
		rs, err := svc.Revoke(code, by)
		if err != nil {
			return err
		}
		if len(rs) == 0 {
			fmt.Println("nothing approved to revoke")
		}
		for _, r := range rs {
			fmt.Printf("Revoked %s (%s).\n", r.Code, r.Label)
		}
		fmt.Println("Commands that are already running keep running.")
		return nil
	case "log":
		n := 40
		if len(args) == 1 {
			if n, err = strconv.Atoi(args[0]); err != nil || n < 1 || n > 100000 {
				return fail(2, "LINES must be a number")
			}
		} else if len(args) > 1 {
			return fail(2, "usage: mma grant log [LINES]")
		}
		return tail(cfg.Log, n)
	}
	return fail(2, "unknown grant command %s\n%s", sub, usage)
}

// pick returns the request code, or the only pending request.
func pick(svc *mma.Service, code string) (*mma.Request, error) {
	if code != "" {
		return svc.Get(code)
	}
	rs, err := svc.List()
	if err != nil {
		return nil, err
	}
	var pending []*mma.Request
	for _, r := range rs {
		if r.Status == mma.Pending {
			pending = append(pending, r)
		}
	}
	switch len(pending) {
	case 0:
		return nil, errors.New("no pending requests")
	case 1:
		return pending[0], nil
	}
	return nil, fmt.Errorf("%d requests are pending, name the code. See: mma grant", len(pending))
}

func grantList(svc *mma.Service) error {
	rs, err := svc.List()
	if err != nil {
		return err
	}
	now := svc.Now()
	found := false
	for _, r := range rs {
		switch {
		case r.Status == mma.Pending:
			found = true
			fmt.Print(r.Describe())
			fmt.Printf("  Asked %s ago, expires in %s.\n\n", now.Sub(time.Unix(r.Created, 0)).Truncate(time.Second), time.Unix(r.Expires, 0).Sub(now).Truncate(time.Second))
		case r.Open(now):
			found = true
			fmt.Printf("Approved %s (%s, by %s): %q, %s left. Asked by %s.\n\n", r.Code, r.Kind, r.DecidedBy, r.Label, time.Unix(r.Until, 0).Sub(now).Truncate(time.Second), r.Identity.String())
		}
	}
	if !found {
		fmt.Println("no pending requests, no open grants")
	}
	return nil
}

func decide(svc *mma.Service) error {
	var d mma.SignedDecision
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fail(2, "decision JSON: %v", err)
	}
	r, err := svc.DecideSigned(d)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s by %s\n", r.Code, r.Status, r.DecidedBy)
	return nil
}

// isTerminal asks the terminal driver; /dev/null is a character device too.
func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return errno == 0
}

func confirm(prompt string) bool {
	fmt.Print(prompt)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(strings.ToLower(line)) == "yes"
}

func tail(path string, n int) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("nothing logged yet")
		return nil
	}
	if err != nil {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	fmt.Println(strings.Join(lines, "\n"))
	return nil
}

func keygen(args []string) error {
	if len(args) != 1 {
		return fail(2, "usage: mma keygen NAME")
	}
	priv, pub, err := mma.GenerateKey()
	if err != nil {
		return err
	}
	name := filepath.Base(args[0])
	if err := writeNew(name+".key", []byte(priv+"\n"), 0o600); err != nil {
		return err
	}
	if err := writeNew(name+".pub", []byte(pub+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s.key (keep it where no agent can read it) and %s.pub (install it as approver_keys/%s.pub)\n", name, name, name)
	return nil
}

// writeNew creates a new file. It never overwrites and never follows a
// symlink, so a planted link cannot redirect the write.
func writeNew(name string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func sign(args []string) error {
	if len(args) < 3 || len(args) > 4 {
		return fail(2, "usage: mma sign KEYFILE NAME approve|reject [MINUTES] < request.json")
	}
	key, err := mma.LoadPrivateKey(args[0])
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	// An event carries the request in "request"; otherwise it is a request.
	var ev struct {
		Request *mma.Request `json:"request"`
	}
	if err := json.Unmarshal(b, &ev); err != nil {
		return fail(2, "request JSON: %v", err)
	}
	r := ev.Request
	if r == nil {
		r = &mma.Request{}
		if err := json.Unmarshal(b, r); err != nil {
			return fail(2, "request JSON: %v", err)
		}
	}
	// Sign only what the hash covers, so the text shown and the approval agree.
	if r.Hash == "" || r.Hash != r.ComputeHash() {
		return errors.New("the request's hash does not match its contents; not signing")
	}
	fmt.Fprint(os.Stderr, r.Describe())
	d := mma.SignedDecision{Code: r.Code, Hash: r.Hash, Decision: args[2], Approver: args[1]}
	if len(args) == 4 {
		if d.Minutes, err = strconv.Atoi(args[3]); err != nil {
			return fail(2, "MINUTES must be a number")
		}
	}
	d.Sign(key)
	return json.NewEncoder(os.Stdout).Encode(d)
}
