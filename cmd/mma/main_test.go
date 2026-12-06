package main

import (
	"os"
	"path/filepath"
	"testing"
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
