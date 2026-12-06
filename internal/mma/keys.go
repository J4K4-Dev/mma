package mma

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
)

// GenerateKey returns a new approver key pair, both base64: the private key
// as its 32-byte seed, the public key as 32 bytes.
func GenerateKey() (priv, pub string, err error) {
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Seed()), base64.StdEncoding.EncodeToString(p), nil
}

// LoadPrivateKey reads a key file written by GenerateKey.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("not an mma private key")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// FilterEnv keeps well-formed NAME=value entries and drops the variables
// that decide how programs are found or loaded and who they run as.
func FilterEnv(entries []string) []string {
	var out []string
	for _, e := range entries {
		name, _, ok := strings.Cut(e, "=")
		if !ok || !envNameOK(name) {
			continue
		}
		switch {
		case name == "PATH", name == "HOME", name == "USER", name == "LOGNAME", name == "SHELL",
			name == "PWD", name == "OLDPWD", name == "IFS", name == "ENV", name == "BASH_ENV",
			name == "CDPATH", name == "GLOBIGNORE", name == "PS4", name == "SHELLOPTS", name == "BASHOPTS",
			name == "PYTHONPATH", name == "PYTHONSTARTUP", name == "PERL5LIB", name == "PERL5OPT",
			name == "RUBYLIB", name == "RUBYOPT", name == "NODE_OPTIONS", name == "GCONV_PATH",
			strings.HasPrefix(name, "SUDO_"), strings.HasPrefix(name, "LD_"),
			strings.HasPrefix(name, "BASH_FUNC_"), strings.HasPrefix(name, "MMA_"):
			continue
		}
		out = append(out, e)
	}
	return out
}

func envNameOK(s string) bool {
	if s == "" {
		return false
	}
	for i, c := range s {
		if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
