// Package identity says who is asking. Each provider adds attributes to an
// identity; the Unix user always comes first and is the only attribute sudo
// vouches for. Other providers add self-declared attributes (a label, an Amp
// thread ID) or verified ones (a Tailscale peer).
package identity

import (
	"fmt"
	"os/user"
	"regexp"
	"strconv"
	"strings"
)

// Attr is one fact about the caller.
type Attr struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	// Verified is true when MMA checked the value itself; false when the caller
	// declared it. Self-declared values describe a request for the approver,
	// they are not authentication.
	Verified bool `json:"verified"`
}

// Identity is the caller as the providers saw it.
type Identity struct {
	UID   int    `json:"uid"`
	User  string `json:"user"`
	Attrs []Attr `json:"attrs"`
}

// Key identifies the caller for authorization: who may use, run, wait for or
// close a request or session. It is the Unix user and the verified attributes
// only. Self-declared values (a label, an Amp thread ID from the environment)
// are not in it: any process of the same Unix user can declare any value, so
// they cannot keep one caller from another. Attribute order is fixed by the
// provider order in the configuration.
func (id Identity) Key() string {
	parts := []string{"uid=" + strconv.Itoa(id.UID)}
	for _, a := range id.Attrs {
		if a.Verified {
			parts = append(parts, a.Kind+"="+a.Value)
		}
	}
	return strings.Join(parts, " ")
}

// String is the identity for people: the key plus which values are self-declared.
func (id Identity) String() string {
	parts := []string{"user " + id.User}
	for _, a := range id.Attrs {
		s := a.Kind + " " + a.Value
		if !a.Verified {
			s += " (self-declared)"
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ", ")
}

// Checked is the identity for people, as far as MMA checked it: the Unix
// user and the verified attributes.
func (id Identity) Checked() []string {
	out := []string{"user " + id.User}
	for _, a := range id.Attrs {
		if a.Verified {
			out = append(out, attrName(a.Kind)+" "+a.Value)
		}
	}
	return out
}

// Claimed is the self-declared attributes for people.
func (id Identity) Claimed() []string {
	var out []string
	for _, a := range id.Attrs {
		if !a.Verified {
			out = append(out, attrName(a.Kind)+" "+a.Value)
		}
	}
	return out
}

func attrName(kind string) string {
	switch kind {
	case "tailscale":
		return "tailscale node"
	case "tailscale-host":
		return "host"
	case "amp-thread":
		return "thread"
	case "label":
		return "agent"
	}
	return kind
}

// Get returns the value of the first attribute of a kind.
func (id Identity) Get(kind string) string {
	for _, a := range id.Attrs {
		if a.Kind == kind {
			return a.Value
		}
	}
	return ""
}

// Set replaces or adds an attribute.
func (id *Identity) Set(a Attr) {
	for i := range id.Attrs {
		if id.Attrs[i].Kind == a.Kind {
			id.Attrs[i] = a
			return
		}
	}
	id.Attrs = append(id.Attrs, a)
}

// Caller is what a provider can look at.
type Caller struct {
	// UID is the user who called: SUDO_UID when MMA runs through sudo,
	// otherwise the real user ID.
	UID int
	// PID is the process to start an ancestry walk from (MMA's parent).
	PID int
	// Declared holds self-declared values by provider name, such as
	// "amp-thread" or "label", taken from flags and the client's environment.
	Declared map[string]string
}

// Provider adds what it knows about the caller to id.
type Provider interface {
	Name() string
	Identify(c Caller, id *Identity) error
}

// Resolve runs the providers in order. The Unix user is always set first.
func Resolve(c Caller, providers []Provider) (Identity, error) {
	id := Identity{UID: c.UID, User: UserName(c.UID)}
	for _, p := range providers {
		if err := p.Identify(c, &id); err != nil {
			return Identity{}, fmt.Errorf("identity %s: %w", p.Name(), err)
		}
	}
	return id, nil
}

// UserName returns the login name of uid, or the number when it has none.
func UserName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return strconv.Itoa(uid)
}

var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,63}$`)

// Label is a self-declared name such as "deploy-bot" or "laptop-claude".
type Label struct{}

func (Label) Name() string { return "label" }

func (Label) Identify(c Caller, id *Identity) error {
	v := c.Declared["label"]
	if v == "" {
		return nil
	}
	if !labelRE.MatchString(v) {
		return fmt.Errorf("label must match %s", labelRE)
	}
	id.Set(Attr{Kind: "label", Value: v})
	return nil
}

// ThreadRE matches an Amp thread ID.
var ThreadRE = regexp.MustCompile(`^T-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// AmpThread is the Amp thread ID the client found in AMP_THREAD_ID (or
// AMP_CURRENT_THREAD_ID, or --thread). It is optional: without it a request is
// just a named request by a Unix user.
type AmpThread struct{}

func (AmpThread) Name() string { return "amp-thread" }

func (AmpThread) Identify(c Caller, id *Identity) error {
	v := c.Declared["amp-thread"]
	if v == "" {
		return nil
	}
	if !ThreadRE.MatchString(v) {
		return fmt.Errorf("not an Amp thread ID: %q", v)
	}
	// A verified thread, such as one from the Tailscale provider, wins.
	if cur := id.Get("amp-thread"); cur != "" {
		return nil
	}
	id.Set(Attr{Kind: "amp-thread", Value: v})
	return nil
}
