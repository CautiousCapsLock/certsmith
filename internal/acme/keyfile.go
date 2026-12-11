package acme

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// Private keys at rest. Every private key CertSmith keeps (certificate keys, ACME account keys, the built-in
// test CA's key) is written sealed with the same master key as the stored credentials, so a copy of the
// data directory, or a backup of it, gives none of them away without that key. A key written by an earlier
// version, in clear, is still read, and is sealed when SealKeys runs at start-up.

// Sealer is what seals and opens: the secret box of the data directory.
type Sealer interface {
	Seal(string) string
	Unseal(string) (string, error)
}

var (
	sealerMu sync.RWMutex
	sealer   Sealer
)

// UseSealer sets the box keys are sealed with. Without one (tests) keys are written in clear.
func UseSealer(s Sealer) { sealerMu.Lock(); sealer = s; sealerMu.Unlock() }

func currentSealer() Sealer { sealerMu.RLock(); defer sealerMu.RUnlock(); return sealer }

var sealedPrefix = []byte("enc:v1:")

// writeKey writes a private key, sealed, through a temporary file renamed into place.
func writeKey(path string, pemData []byte) error {
	data := pemData
	if s := currentSealer(); s != nil {
		data = []byte(s.Seal(string(pemData)) + "\n")
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readKey reads a private key written by writeKey, or in clear by an earlier version.
func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimSpace(b)
	if !bytes.HasPrefix(b, sealedPrefix) {
		return b, nil
	}
	s := currentSealer()
	if s == nil {
		return nil, errors.New(filepath.Base(path) + " is sealed, and no master key is open")
	}
	pt, err := s.Unseal(string(b))
	if err != nil {
		return nil, errors.New(filepath.Base(path) + " cannot be opened with this master key")
	}
	return []byte(pt), nil
}

// SealKeys seals every private key in the data directory that is still in clear, and says how many.
func SealKeys(dataDir string) (int, error) {
	if currentSealer() == nil {
		return 0, errors.New("no master key is open")
	}
	var paths []string
	for _, pattern := range []string{"certs/*/key.pem", "acme/*/account.key", "selfsigned-ca/ca.key"} {
		m, _ := filepath.Glob(filepath.Join(dataDir, pattern))
		paths = append(paths, m...)
	}
	n := 0
	for _, p := range paths {
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return n, err
		}
		if bytes.HasPrefix(bytes.TrimSpace(b), sealedPrefix) {
			continue
		}
		if err := writeKey(p, b); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
