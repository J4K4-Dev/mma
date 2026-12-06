package scope

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Programs that give a root shell or run arbitrary code no matter which
// arguments they get, through options, escapes or the input they read.
var alwaysRoot = set(
	"sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "busybox",
	"env", "sudo", "su", "doas", "runuser", "setpriv", "nsenter", "chroot", "unshare", "systemd-run",
	"python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh", "irb",
	"vi", "vim", "nvim", "view", "nano", "emacs", "ed", "less", "more", "man", "script", "expect",
	"tmux", "screen", "gdb", "strace", "ltrace",
)

// Programs that can write any file or run other programs once their arguments
// are not fixed.
var rootWithWildcards = set(
	"find", "xargs", "cp", "mv", "dd", "tee", "install", "ln", "chmod", "chown", "chgrp", "truncate",
	"rsync", "tar", "cpio", "zip", "unzip", "git", "ssh", "scp", "sftp", "curl", "wget", "sed", "awk",
	"gawk", "mawk", "mount", "umount", "crontab", "at", "make", "timeout", "nice", "nohup", "watch",
	"apt", "apt-get", "dpkg", "snap", "pip", "pip3", "npm", "npx", "yarn", "pnpm", "bun", "go", "cargo",
	"kubectl", "crictl", "ctr", "helm", "journalctl", "visudo", "passwd", "usermod", "useradd",
	"openssl", "iptables", "ip6tables", "nft", "ip", "sysctl", "modprobe", "insmod", "kill", "pkill",
)

// Container runtimes: these subcommands are root on the host
// (docker run -v /:/host --privileged, docker exec, docker cp, ...).
var containerTools = set("docker", "podman", "nerdctl")
var containerRoot = set("run", "exec", "create", "cp", "compose", "container", "service", "stack",
	"plugin", "build", "buildx", "builder", "update", "swarm", "context", "commit", "load", "import", "volume")

// systemctl subcommands that create or change units or the manager's environment.
var systemctlRoot = set("edit", "link", "enable", "reenable", "preset", "preset-all", "revert",
	"set-property", "set-environment", "import-environment", "add-wants", "add-requires", "daemon-reexec")

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

func hasWildcard(el string) bool {
	escaped := false
	for _, r := range el {
		switch {
		case escaped:
			escaped = false
		case r == '\\':
			escaped = true
		case r == '*' || r == '?':
			return true
		}
	}
	return false
}

// Warnings lists the reasons why a pattern may be root in disguise. It knows
// common tools; an empty result does not prove a pattern is safe.
func Warnings(p Pattern) []string {
	if len(p) == 0 {
		return nil
	}
	prog := filepath.Base(p[0])
	rest := p[1:]
	wild := false
	for _, el := range rest {
		if hasWildcard(el) {
			wild = true
		}
	}
	shown := p.String()
	switch {
	case alwaysRoot[prog] || strings.HasPrefix(prog, "python"):
		return []string{fmt.Sprintf("%s: %s can start a root shell or run any code; this is effectively unscoped root", shown, prog)}
	case containerTools[prog]:
		if len(rest) == 0 {
			return nil
		}
		if hasWildcard(rest[0]) {
			return []string{fmt.Sprintf("%s: any %s subcommand, including \"run -v /:/host --privileged\"; this is effectively unscoped root", shown, prog)}
		}
		if containerRoot[rest[0]] || strings.HasPrefix(rest[0], "-") {
			return []string{fmt.Sprintf("%s: \"%s %s\" can run code as root on the host or change its files", shown, prog, rest[0])}
		}
	case prog == "systemctl":
		if len(rest) == 0 {
			return nil
		}
		if hasWildcard(rest[0]) {
			return []string{fmt.Sprintf("%s: any systemctl subcommand, including \"edit\" and \"link\", which run any code as root", shown)}
		}
		if systemctlRoot[rest[0]] {
			return []string{fmt.Sprintf("%s: \"systemctl %s\" can make systemd run any code as root", shown, rest[0])}
		}
	case rootWithWildcards[prog]:
		if wild {
			return []string{fmt.Sprintf("%s: %s with wildcard arguments can write any file or run other programs as root", shown, prog)}
		}
	}
	return nil
}
