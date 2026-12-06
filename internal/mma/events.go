package mma

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

// Events sent to hooks and written to the audit log.
const (
	EvRequestCreated   = "request.created"   // a new request waits for a decision
	EvRequestDecided   = "request.decided"   // approved or rejected
	EvRequestExpired   = "request.expired"   // nobody decided in time
	EvRequestWithdrawn = "request.withdrawn" // the agent withdrew it
	EvGrantEnded       = "grant.ended"       // a session or one-shot grant ended: closed, revoked, ran out, used
	EvCommandStarted   = "command.started"   // a command starts as root
	EvCommandFinished  = "command.finished"  // a command of a one-shot request with several commands finished
)

var knownEvents = map[string]bool{
	EvRequestCreated: true, EvRequestDecided: true, EvRequestExpired: true, EvRequestWithdrawn: true,
	EvGrantEnded: true, EvCommandStarted: true, EvCommandFinished: true,
}

// Event is what hooks receive on standard input, as one JSON object.
type Event struct {
	Event string    `json:"event"`
	Time  time.Time `json:"time"`
	// Request is the full request, including its hash, which a signed
	// decision must name.
	Request *Request `json:"request"`
	// Prompt is the approval text: show it as it is, it includes the exact
	// commands or patterns and the warnings next to the agent's label.
	Prompt string `json:"prompt,omitempty"`
	// Argv and Exit describe a command for command events.
	Argv []string `json:"argv,omitempty"`
	Exit *int     `json:"exit,omitempty"`
}

// Audit is the append-only audit log: one JSON object per line.
type Audit struct{ Path string }

// Write appends one entry. An error means the action must not go ahead.
func (a Audit) Write(now time.Time, event string, r *Request, extra map[string]any) error {
	e := map[string]any{"time": now.UTC().Format(time.RFC3339), "event": event}
	if r != nil {
		e["code"] = r.Code
		e["kind"] = r.Kind
		e["user"] = r.Identity.User
		e["identity"] = r.Identity.String()
		e["label"] = r.Label
		e["hash"] = r.Hash
		e["status"] = r.Status
	}
	for k, v := range extra {
		e[k] = v
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	return f.Sync()
}

// runHooks runs every hook for the event, one after the other, each with its
// timeout. Failures are logged and never block the action.
func (s *Service) runHooks(ev Event) {
	if len(s.Cfg.Hooks) == 0 {
		return
	}
	if ev.Request != nil && ev.Prompt == "" {
		ev.Prompt = ev.Request.Describe()
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return
	}
	for i, h := range s.Cfg.Hooks {
		if !hookWants(h, ev.Event) {
			continue
		}
		if err := runHook(h, ev.Event, body, s.Cfg.Path); err != nil {
			_ = s.Audit.Write(s.Now(), "hook.failed", ev.Request, map[string]any{"hook": i, "for": ev.Event, "error": err.Error()})
		}
	}
}

func hookWants(h Hook, event string) bool {
	if len(h.Events) == 0 {
		return true
	}
	for _, e := range h.Events {
		if e == event {
			return true
		}
	}
	return false
}

func runHook(h Hook, event string, body []byte, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), h.Timeout.Duration)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.Command[0], h.Command[1:]...)
	cmd.Stdin = bytes.NewReader(body)
	cmd.Env = []string{"PATH=" + path, "MMA_EVENT=" + event, "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if h.User != "" {
		u, err := user.Lookup(h.User)
		if err != nil {
			return err
		}
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}
		cmd.Env = append(cmd.Env, "HOME="+u.HomeDir, "USER="+u.Username)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if len(out) > 200 {
			out = out[:200]
		}
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}
