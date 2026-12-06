package main

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

// forwardSignals passes signals that MMA receives to the running child, so
// that a supervisor's SIGTERM reaches the command. Ctrl-C from a terminal
// reaches the child directly, as it is in the same process group.
func forwardSignals(c *exec.Cmd) func() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-ch:
				if c.Process != nil && s != syscall.SIGINT && s != syscall.SIGQUIT {
					_ = c.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}
