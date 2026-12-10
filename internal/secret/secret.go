// Package secret encrypts credentials at rest with AES-256-GCM.
//
// The key comes, in this order, from CERTSMITH_MASTER_KEY (64 hex chars), from the systemd credential
// "certsmith-master-key" (sealed by the installer, opened by systemd for the service only), or from the key
// file in the data directory. A new key is made only for a data directory that holds nothing yet: one that
// already holds encrypted data and no key is an error, not a fresh start.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const prefix = "enc:v1:"

// Mask is what the API shows in place of a stored secret.
const Mask = "********"

type Box struct{ aead cipher.AEAD }

// CredentialName is the systemd credential that holds the master key.
const CredentialName = "certsmith-master-key"

// used reports whether a data directory already holds data a new key could not open.
func used(dataDir string) bool {
	for _, p := range []string{"db.json", "certs", "acme"} {
		if _, err := os.Stat(filepath.Join(dataDir, p)); err == nil {
			return true
		}
	}
	return false
}

func Open(dataDir string) (*Box, error) {
	keyHex := strings.TrimSpace(os.Getenv("CERTSMITH_MASTER_KEY"))
	if keyHex == "" {
		if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
			if b, err := os.ReadFile(filepath.Join(dir, CredentialName)); err == nil {
				keyHex = strings.TrimSpace(string(b))
			}
		}
	}
	if keyHex == "" {
		path := filepath.Join(dataDir, "master.key")
		b, err := os.ReadFile(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if used(dataDir) {
				return nil, errors.New("the master key is missing: this data directory holds encrypted data, and no key was found " +
					"(in CERTSMITH_MASTER_KEY, the systemd credential " + CredentialName + ", or " + path + "). " +
					"Restore it from the recovery key; a new key would open none of it")
			}
			raw := make([]byte, 32)
			if _, err := rand.Read(raw); err != nil {
				return nil, err
			}
			keyHex = hex.EncodeToString(raw)
			if err := os.WriteFile(path, []byte(keyHex+"\n"), 0o600); err != nil {
				return nil, err
			}
		case err != nil:
			return nil, err
		default:
			keyHex = strings.TrimSpace(string(b))
		}
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return nil, errors.New("master key must be 64 hex characters")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

func (b *Box) Seal(s string) string {
	if s == "" || strings.HasPrefix(s, prefix) {
		return s
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return prefix + base64.StdEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(s), nil))
}

func (b *Box) Unseal(s string) (string, error) {
	if !strings.HasPrefix(s, prefix) {
		return s, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, prefix))
	if err != nil {
		return "", err
	}
	if len(raw) < b.aead.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	pt, err := b.aead.Open(nil, raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt (wrong master key?): %w", err)
	}
	return string(pt), nil
}
