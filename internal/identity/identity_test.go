package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type fakeProc struct {
	t    *testing.T
	root string
}

func (f fakeProc) add(pid, ppid, uid int, exe string, args ...string) {
	dir := filepath.Join(f.root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		f.t.Fatal(err)
	}
	status := fmt.Sprintf("Name:\tx\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\n", ppid, uid, uid, uid, uid)
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644); err != nil {
		f.t.Fatal(err)
	}
	if exe != "" {
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			f.t.Fatal(err)
		}
	}
}

const tsd = "/usr/sbin/tailscaled"

func tailscale(root string) Tailscale {
	return Tailscale{
		Proc:          Proc{Root: root},
		TailscaledPID: func() int { return 100 },
		Tailscaled:    tsd,
		Whois: func(ip string) (Peer, error) {
			switch ip {
			case "100.1.2.3":
				return Peer{StableID: "nORB1CNTRL", Hostname: "amp-orb-t-0000aaaa-0000-0000-0000-000000000001"}, nil
			case "100.9.9.9":
				return Peer{StableID: "nLAPTOP1CNTRL", Hostname: "laptop"}, nil
			case "100.8.8.8": // another device that calls itself laptop
				return Peer{StableID: "nLAPTOP2CNTRL", Hostname: "laptop"}, nil
			}
			return Peer{}, fmt.Errorf("no peer %s", ip)
		},
		ThreadHostname: regexp.MustCompile(`^amp-orb-t-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`),
	}
}

// A process tree as Tailscale SSH builds it: tailscaled (100) starts a root
// monitor (200, also tailscaled), which starts "tailscaled be-child ssh" (300)
// as the user, which starts the shell (400) that calls mma.
func sshTree(t *testing.T, ip string) string {
	f := fakeProc{t, t.TempDir()}
	f.add(100, 1, 0, tsd, tsd)
	f.add(200, 100, 0, tsd, tsd, "be-child", "ssh", "--monitor")
	f.add(300, 200, 1001, tsd, tsd, "be-child", "ssh", "--uid=1001", "--remote-ip="+ip, "--")
	f.add(400, 300, 1001, "/usr/bin/bash", "bash")
	return f.root
}

func TestTailscaleThreadIsVerified(t *testing.T) {
	root := sshTree(t, "100.1.2.3")
	// The agent declares another thread; the verified one wins, whichever
	// provider runs first.
	c := Caller{UID: 1001, PID: 400, Declared: map[string]string{"amp-thread": "T-ffffffff-0000-0000-0000-000000000009"}}
	for _, order := range [][]Provider{
		{tailscale(root), AmpThread{}},
		{AmpThread{}, tailscale(root)},
	} {
		id, err := Resolve(c, order)
		if err != nil {
			t.Fatal(err)
		}
		if id.Get("amp-thread") != "T-0000aaaa-0000-0000-0000-000000000001" {
			t.Fatalf("thread = %q", id.Get("amp-thread"))
		}
		for _, a := range id.Attrs {
			if a.Verified != (a.Kind != "tailscale-host") {
				t.Fatalf("attribute %+v", a)
			}
		}
	}
}

func TestTailscaleOtherPeer(t *testing.T) {
	id, err := Resolve(Caller{UID: 1001, PID: 400}, []Provider{tailscale(sshTree(t, "100.9.9.9"))})
	if err != nil {
		t.Fatal(err)
	}
	if id.Get("tailscale") != "nLAPTOP1CNTRL" || id.Get("tailscale-host") != "laptop" || id.Get("amp-thread") != "" {
		t.Fatalf("got %+v", id.Attrs)
	}
}

// Host names are chosen by the peer: two devices with the same name are two
// callers, keyed by their node IDs, and a peer that whois cannot name is
// refused instead of becoming "unknown" (MMA-TAILSCALE-HOSTNAME).
func TestTailscaleKeyedByNode(t *testing.T) {
	a, err := Resolve(Caller{UID: 1001, PID: 400}, []Provider{tailscale(sshTree(t, "100.9.9.9"))})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Resolve(Caller{UID: 1001, PID: 400}, []Provider{tailscale(sshTree(t, "100.8.8.8"))})
	if err != nil {
		t.Fatal(err)
	}
	if a.Key() == b.Key() {
		t.Fatalf("two devices named laptop share the key %q", a.Key())
	}
	if _, err := Resolve(Caller{UID: 1001, PID: 400}, []Provider{tailscale(sshTree(t, "100.7.7.7"))}); err == nil {
		t.Fatal("a peer whois cannot name was accepted")
	}
}

func TestTailscaleForgedTree(t *testing.T) {
	// The agent starts its own process named like tailscaled be-child; its
	// parent is not the root monitor of the running tailscaled.
	f := fakeProc{t, t.TempDir()}
	f.add(100, 1, 0, tsd, tsd)
	f.add(250, 1, 1001, "/home/agent/fake", "/home/agent/fake")
	f.add(300, 250, 1001, tsd, tsd, "be-child", "ssh", "--remote-ip=100.1.2.3", "--")
	f.add(400, 300, 1001, "/usr/bin/bash", "bash")
	id, err := Resolve(Caller{UID: 1001, PID: 400}, []Provider{tailscale(f.root)})
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Attrs) != 0 {
		t.Fatalf("forged tree gave %+v", id.Attrs)
	}
}

func TestDeclared(t *testing.T) {
	id, err := Resolve(Caller{UID: 1001, Declared: map[string]string{"label": "deploy-bot", "amp-thread": "T-00000000-0000-0000-0000-000000000001"}}, []Provider{AmpThread{}, Label{}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(id.String(), "(self-declared)") || !strings.Contains(id.Full(), "label~=deploy-bot") || id.Key() != "uid=1001" {
		t.Fatalf("self-declared values not marked: %s / %s", id.String(), id.Key())
	}
	for _, bad := range []map[string]string{{"label": "-x"}, {"label": "a b"}, {"amp-thread": "T-nope"}} {
		if _, err := Resolve(Caller{UID: 1001, Declared: bad}, []Provider{AmpThread{}, Label{}}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
