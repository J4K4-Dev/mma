package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/J4K4-Dev/mma/internal/mma"
)

// Output for people looks like the approval text: a headline with the status
// and the agent's label, what runs, then dim details. Colors only on a terminal.
var color = isTerminal(os.Stdout)

// headline prints a line such as "Approved   Restart nginx".
func headline(st mma.Status, label string) { fmt.Println(mma.Headline(color, st, label)) }

// detail prints one dim line, its parts separated by " · ".
func detail(parts ...string) {
	fmt.Println("  " + mma.Paint(color, "2", strings.Join(parts, " · ")))
}

// kind describes a request in a few words, such as "session for 10 min".
func kind(r *mma.Request) string {
	if r.Kind == mma.Session {
		return fmt.Sprintf("session for %d min", r.Minutes)
	}
	return "run once"
}
