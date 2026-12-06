package mma

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/J4K4-Dev/mma/internal/identity"
)

// ErrNotApprover means the caller may not decide on the command line.
var ErrNotApprover = errors.New("not an approver")

// CallerUID is the Unix user behind a call: SUDO_UID when MMA runs through
// sudo (sudo sets it and the caller cannot override it), otherwise the real
// user ID.
func CallerUID(uid int, sudoUID string) (int, error) {
	if sudoUID == "" {
		return uid, nil
	}
	n, err := strconv.Atoi(sudoUID)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid SUDO_UID %q", sudoUID)
	}
	return n, nil
}

// CheckApprover decides whether a command-line decision may go ahead. MMA
// must run as root, and the user behind the call must be listed in
// approvers. The agent reaches MMA through sudo, so its SUDO_UID is its own
// user, which is not an approver; the request's own user is refused again in
// Decide.
func CheckApprover(cfg *Config, euid, uid int, sudoUID string) (int, error) {
	if euid != 0 {
		return 0, fmt.Errorf("%w: decisions need root", ErrNotApprover)
	}
	caller, err := CallerUID(uid, sudoUID)
	if err != nil {
		return 0, err
	}
	ok, err := cfg.ApproverUIDs()
	if err != nil {
		return 0, err
	}
	if !ok[caller] {
		return 0, fmt.Errorf("%w: user %s is not listed in approvers", ErrNotApprover, identity.UserName(caller))
	}
	return caller, nil
}
