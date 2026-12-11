package acme

import (
	"context"

	"github.com/CautiousCapsLock/certsmith/internal/model"
	"github.com/CautiousCapsLock/certsmith/internal/plugin"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CautiousCapsLock/certsmith/internal/secret"
)

func TestPrivateKeysAreKeptSealed(t *testing.T) {
	dir := t.TempDir()
	box, err := secret.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := testBundle(t)
	// a key in clear, as an earlier version left it, is read, then sealed at start-up
	if err := Save(dir, "c1", b); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(dir, "acme", "x"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "acme", "x", "account.key"), b.KeyPEM, 0o600)
	UseSealer(box)
	t.Cleanup(func() { UseSealer(nil) })
	if got, err := Load(dir, "c1", "c", nil); err != nil || string(got.KeyPEM) != strings.TrimSpace(string(b.KeyPEM)) && string(got.KeyPEM) != string(b.KeyPEM) {
		t.Fatalf("an earlier version's key: %v", err)
	}
	if n, err := SealKeys(dir); err != nil || n != 2 {
		t.Fatalf("sealed %d: %v", n, err)
	}
	if n, _ := SealKeys(dir); n != 0 {
		t.Error("sealing twice")
	}
	for _, p := range []string{"certs/c1/key.pem", "acme/x/account.key"} {
		raw, _ := os.ReadFile(filepath.Join(dir, p))
		if strings.Contains(string(raw), "PRIVATE KEY") || !strings.HasPrefix(string(raw), "enc:v1:") {
			t.Errorf("%s is not sealed: %.40s", p, raw)
		}
		if st, _ := os.Stat(filepath.Join(dir, p)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", p, st.Mode())
		}
	}
	got, err := Load(dir, "c1", "c", nil)
	if err != nil || !strings.Contains(string(got.KeyPEM), "PRIVATE KEY") {
		t.Fatalf("a sealed key cannot be read back: %v", err)
	}
	// a newly saved key is sealed straight away
	if err := Save(dir, "c2", b); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "certs/c2/key.pem")); strings.Contains(string(raw), "PRIVATE KEY") {
		t.Error("a new key was written in clear")
	}
	// with another master key, nothing opens
	other, _ := secret.Open(t.TempDir())
	UseSealer(other)
	if _, err := Load(dir, "c1", "c", nil); err == nil || !strings.Contains(err.Error(), "cannot be opened with this master key") {
		t.Errorf("err = %v", err)
	}
}

func testBundle(t *testing.T) *plugin.Bundle {
	t.Helper()
	iss := &Issuer{DataDir: t.TempDir()}
	b, err := iss.Issue(context.Background(), Request{Name: "t", Domains: []string{"a.example.com"}, KeyType: "ec256", Settings: model.Settings{ACMEDirectory: model.DirSelfSigned}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The built-in test CA's key is sealed too, and the CA still issues after a restart.
func TestTheTestCAKeyIsSealedAndStillWorks(t *testing.T) {
	box, _ := secret.Open(t.TempDir())
	UseSealer(box)
	t.Cleanup(func() { UseSealer(nil) })
	dir := t.TempDir()
	iss := &Issuer{DataDir: dir}
	req := Request{Name: "t", Domains: []string{"a.example.com"}, KeyType: "ec256", Settings: model.Settings{ACMEDirectory: model.DirSelfSigned}}
	if _, err := iss.Issue(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "selfsigned-ca", "ca.key")); strings.Contains(string(raw), "PRIVATE KEY") {
		t.Error("the test CA key is in clear")
	}
	if _, err := (&Issuer{DataDir: dir}).Issue(context.Background(), req); err != nil {
		t.Fatalf("after a restart: %v", err)
	}
}
