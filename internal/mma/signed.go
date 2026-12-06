package mma

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// SignedDecision is what an approval adapter submits through "mma decide":
// a decision on one request, signed with an approver's ed25519 key. The
// private key lives with the approver (a phone, a plugin backend), never on
// a machine the agent can read; the server has only the public key.
type SignedDecision struct {
	Code      string `json:"code"`
	Hash      string `json:"hash"`
	Decision  string `json:"decision"` // "approve" or "reject"
	Minutes   int    `json:"minutes,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Approver  string `json:"approver"`  // name of the key: approver_keys/NAME.pub
	Signature string `json:"signature"` // base64 ed25519 signature of Message()
}

var keyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// Message is the exact byte string that is signed. It names the request's
// hash, so a signature approves exactly the request that was shown, and the
// hash contains a random nonce, so a signature cannot be replayed on another
// request.
func (d SignedDecision) Message() []byte {
	return []byte(strings.Join([]string{
		"mma-decision-v1", d.Code, d.Hash, d.Decision, strconv.Itoa(d.Minutes), d.Approver, d.Reason,
	}, "\n") + "\n")
}

// Sign fills in the signature.
func (d *SignedDecision) Sign(key ed25519.PrivateKey) {
	d.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, d.Message()))
}

// LoadApproverKey reads dir/NAME.pub: one line with the base64 public key.
// The file and its directories must be root's and not writable by others.
func LoadApproverKey(dir, name string, trusted func(string) error) (ed25519.PublicKey, error) {
	if !keyNameRE.MatchString(name) {
		return nil, fmt.Errorf("invalid approver name %q", name)
	}
	path := filepath.Join(dir, name+".pub")
	if trusted != nil {
		if err := trusted(path); err != nil {
			return nil, fmt.Errorf("approver key %s: %w", name, err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no approver key %s: %w", name, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("approver key %s is not a base64 ed25519 public key", name)
	}
	return ed25519.PublicKey(raw), nil
}

// ErrBadSignature means the signature does not verify.
var ErrBadSignature = errors.New("signature does not verify")

// DecideSigned verifies a signed decision and applies it. Anyone may submit
// one, including the agent: without the approver's private key it cannot
// make one that verifies.
func (s *Service) DecideSigned(d SignedDecision) (*Request, error) {
	if d.Decision != "approve" && d.Decision != "reject" {
		return nil, errors.New(`decision must be "approve" or "reject"`)
	}
	pub, err := LoadApproverKey(s.Cfg.ApproverKeys, d.Approver, s.Trusted)
	if err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil || !ed25519.Verify(pub, d.Message(), sig) {
		return nil, ErrBadSignature
	}
	return s.Decide(Decision{
		Code: d.Code, Hash: d.Hash, Approve: d.Decision == "approve", Minutes: d.Minutes,
		By: "key " + d.Approver, ByUID: -1, Reason: d.Reason,
	})
}
