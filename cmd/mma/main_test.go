package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/J4K4-Dev/mma/internal/mma"
)

// Through sudo, the tools would write and read files as root for the agent
// (MMA-SUDO-KEY-TOOLS-ROOT). They must refuse before touching any file.
func TestToolsRefusedThroughSudo(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("SUDO_UID", "1001")
	for _, args := range [][]string{
		{"keygen", "phone"},
		{"sign", filepath.Join(dir, "phone.key"), "phone", "approve"},
	} {
		if err := run(args); err == nil {
			t.Errorf("%q through sudo: no error", args)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("keygen through sudo wrote %d files", len(entries))
	}
}

// keygen never writes through a symlink, which could point at a root file.
func TestKeygenDoesNotFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("SUDO_UID", "")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, "phone.key"); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", "phone"}); err == nil {
		t.Fatal("keygen wrote through a symlink")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep\n" {
		t.Fatalf("symlink target changed to %q", b)
	}
	// Without the link it works, and refuses to overwrite its own output.
	os.Remove("phone.key")
	if err := run([]string{"keygen", "phone"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"keygen", "phone"}); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
}

// Commands run as root get a fixed environment: variables such as
// GIT_CONFIG_GLOBAL or PAGER would make an approved "git status" or
// "systemctl status" run the caller's code (MMA-KEEPENV-ROOT).
func TestChildEnvIsFixed(t *testing.T) {
	for _, v := range []string{"GIT_CONFIG_GLOBAL", "GIT_PAGER", "PAGER", "SYSTEMD_PAGER", "APT_CONFIG", "TAR_OPTIONS", "KUBECONFIG", "OPENSSL_CONF", "MAKEFILES", "LESSOPEN", "TERM"} {
		t.Setenv(v, "/home/agent/evil")
	}
	cfg := &mma.Config{Path: "/usr/bin:/bin"}
	got := strings.Join(childEnv(cfg), "\n")
	want := "PATH=/usr/bin:/bin\nHOME=/root\nUSER=root\nLOGNAME=root\nSHELL=/bin/sh"
	if got != want {
		t.Fatalf("childEnv =\n%s\nwant\n%s", got, want)
	}
}
