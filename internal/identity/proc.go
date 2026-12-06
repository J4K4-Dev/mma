package identity

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Proc reads process facts from a procfs root, "/proc" in production.
type Proc struct{ Root string }

func (p Proc) path(pid int, name string) string {
	return filepath.Join(p.Root, strconv.Itoa(pid), name)
}

// Status returns the parent PID and the real UID of pid.
func (p Proc) Status(pid int) (ppid, uid int, err error) {
	b, err := os.ReadFile(p.path(pid, "status"))
	if err != nil {
		return 0, 0, err
	}
	ppid, uid = -1, -1
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "PPid:":
			ppid, _ = strconv.Atoi(f[1])
		case "Uid:":
			uid, _ = strconv.Atoi(f[1])
		}
	}
	if ppid < 0 || uid < 0 {
		return 0, 0, fmt.Errorf("pid %d: incomplete status", pid)
	}
	return ppid, uid, nil
}

// Cmdline returns the argument vector of pid.
func (p Proc) Cmdline(pid int) []string {
	b, err := os.ReadFile(p.path(pid, "cmdline"))
	if err != nil || len(b) == 0 {
		return nil
	}
	return strings.Split(string(bytes.TrimRight(b, "\x00")), "\x00")
}

// Exe returns the executable of pid.
func (p Proc) Exe(pid int) string {
	s, _ := os.Readlink(p.path(pid, "exe"))
	return s
}

// Ancestors returns pid and its ancestors up to, not including, PID 1.
func (p Proc) Ancestors(pid int) []int {
	var out []int
	for i := 0; pid > 1 && i < 256; i++ {
		out = append(out, pid)
		ppid, _, err := p.Status(pid)
		if err != nil {
			break
		}
		pid = ppid
	}
	return out
}

// UnitMainPID asks systemd for a unit's main PID; 0 when it has none.
func UnitMainPID(unit string) int {
	out, err := exec.Command("systemctl", "show", "-p", "MainPID", "--value", unit).Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

// Unit marks callers that run under one of the listed systemd units, such as
// an agent runner service. The value is verified: it is the main PID of the
// unit, as systemd reports it, found among the caller's ancestors.
type Unit struct {
	Units   []string
	Proc    Proc
	MainPID func(unit string) int
}

func (Unit) Name() string { return "unit" }

func (u Unit) Identify(c Caller, id *Identity) error {
	mains := map[int]string{}
	for _, name := range u.Units {
		if pid := u.MainPID(name); pid > 1 {
			mains[pid] = name
		}
	}
	for _, pid := range u.Proc.Ancestors(c.PID) {
		if name, ok := mains[pid]; ok {
			id.Set(Attr{Kind: "unit", Value: name, Verified: true})
			return nil
		}
	}
	return nil
}

// Tailscale identifies callers that came in through Tailscale SSH. It looks
// for the "tailscaled be-child ssh" process among the caller's ancestors,
// checks that its parent is a root process started by the running tailscaled,
// and asks "tailscale whois" for the peer. The caller cannot forge this: it
// comes from the process tree and from tailscaled.
//
// The verified attribute is the peer node's stable ID, which tailscale
// assigns and the peer cannot choose. Its host name is chosen by the peer and
// may be shared by several nodes, so it is only shown, as a self-declared
// "tailscale-host" attribute. When whois cannot name the node, the call fails.
//
// When ThreadHostname is set and the peer's host name matches it, its first
// group becomes a verified Amp thread ID ("T-" + group), which replaces any
// self-declared one. It is verified as far as the tailnet lets only that
// thread's device use that name; the key still holds the node ID.
type Tailscale struct {
	Proc           Proc
	TailscaledPID  func() int
	Tailscaled     string // path of the tailscaled binary
	Whois          func(ip string) (Peer, error)
	ThreadHostname *regexp.Regexp
}

func (Tailscale) Name() string { return "tailscale" }

var hostRE = regexp.MustCompile(`[^A-Za-z0-9.-]`)

// stableIDRE accepts tailscale's opaque node IDs ("nXXXXCNTRL", "node-abcd")
// and refuses what would break the key: spaces, "=", control characters.
var stableIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Peer is what tailscaled says about a peer: its node's stable ID and the
// host name the peer reports.
type Peer struct {
	StableID string
	Hostname string
}

func (t Tailscale) Identify(c Caller, id *Identity) error {
	tsd := t.TailscaledPID()
	if tsd <= 1 {
		return nil
	}
	for _, pid := range t.Proc.Ancestors(c.PID) {
		args := t.Proc.Cmdline(pid)
		if len(args) < 3 || args[0] != t.Tailscaled || args[1] != "be-child" || args[2] != "ssh" {
			continue
		}
		parent, _, err := t.Proc.Status(pid)
		if err != nil {
			return nil
		}
		gp, uid, err := t.Proc.Status(parent)
		if err != nil || uid != 0 || gp != tsd || t.Proc.Exe(parent) != t.Tailscaled {
			return nil
		}
		ip := ""
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, "--remote-ip="); ok {
				ip = v
			}
		}
		if ip == "" {
			return fmt.Errorf("tailscale SSH session without --remote-ip")
		}
		peer, err := t.Whois(ip)
		if err != nil {
			return fmt.Errorf("tailscale whois %s: %w", ip, err)
		}
		if !stableIDRE.MatchString(peer.StableID) {
			return fmt.Errorf("tailscale whois %s: no node ID", ip)
		}
		host := hostRE.ReplaceAllString(peer.Hostname, "")
		if len(host) > 80 {
			host = host[:80]
		}
		id.Set(Attr{Kind: "tailscale", Value: peer.StableID, Verified: true})
		if host != "" {
			id.Set(Attr{Kind: "tailscale-host", Value: host})
		}
		if t.ThreadHostname != nil {
			if m := t.ThreadHostname.FindStringSubmatch(host); len(m) > 1 && ThreadRE.MatchString("T-"+m[1]) {
				id.Set(Attr{Kind: "amp-thread", Value: "T-" + m[1], Verified: true})
			}
		}
		return nil
	}
	return nil
}

// TailscaleWhois asks the local tailscaled about a peer.
func TailscaleWhois(ip string) (Peer, error) {
	out, err := exec.Command("tailscale", "whois", "--json", ip).Output()
	if err != nil {
		return Peer{}, err
	}
	var w struct {
		Node struct {
			StableID string
			Hostinfo struct{ Hostname string }
		}
	}
	if err := json.Unmarshal(out, &w); err != nil {
		return Peer{}, err
	}
	return Peer{StableID: w.Node.StableID, Hostname: w.Node.Hostinfo.Hostname}, nil
}
