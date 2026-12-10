package secret

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheMasterKeyComesFromTheCredentialFirst(t *testing.T) {
	data, creds := t.TempDir(), t.TempDir()
	key := strings.Repeat("ab", 32)
	_ = os.WriteFile(filepath.Join(creds, CredentialName), []byte(key+"\n"), 0o400)
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	t.Setenv("CERTSMITH_MASTER_KEY", "")
	b, err := Open(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, "master.key")); err == nil {
		t.Error("a key file was written although the credential gave the key")
	}
	sealed := b.Seal("secret")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("CERTSMITH_MASTER_KEY", key)
	b2, _ := Open(t.TempDir())
	if pt, err := b2.Unseal(sealed); err != nil || pt != "secret" {
		t.Errorf("the same key from another source: %q %v", pt, err)
	}
}

// A lost key must never be replaced silently: that would leave every stored secret unreadable, unannounced.
func TestAMissingKeyIsAnErrorForADirectoryInUse(t *testing.T) {
	t.Setenv("CERTSMITH_MASTER_KEY", "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	fresh := t.TempDir()
	if _, err := Open(fresh); err != nil {
		t.Fatalf("a new installation gets a key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(fresh, "master.key")); err != nil {
		t.Error("no key file")
	}
	inUse := t.TempDir()
	_ = os.WriteFile(filepath.Join(inUse, "db.json"), []byte("{}"), 0o600)
	if _, err := Open(inUse); err == nil || !strings.Contains(err.Error(), "recovery key") {
		t.Errorf("err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(inUse, "master.key")); err == nil {
		t.Error("a new key was made for data it cannot open")
	}
}
