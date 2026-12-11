package update

import (
	"bytes"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"errors"
	"strings"
)

// A release carries SHA256SUMS and a signature over it. The public half of the signing key is compiled in;
// the private half is held by the release workflow. The sums name the archives, and so the version: a
// signature cannot be moved to another release.

//go:embed release.pub
var releasePub string

const signContext = "certsmith-release-v1\n"

// ReleaseKey is the public key releases are signed with. It is an error until one has been made.
func ReleaseKey() (ed25519.PublicKey, error) { return ParseKey(releasePub) }

// ParseKey reads a base64 public key.
func ParseKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("this build has no release key")
	}
	return b, nil
}

// Sign signs the contents of SHA256SUMS.
func Sign(priv ed25519.PrivateKey, sums []byte) []byte {
	sig := ed25519.Sign(priv, append([]byte(signContext), sums...))
	return []byte(base64.StdEncoding.EncodeToString(sig) + "\n")
}

// Verify checks a signature made by Sign.
func Verify(pub ed25519.PublicKey, sums, sig []byte) error {
	b, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(sig)))
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, append([]byte(signContext), sums...), b) {
		return errors.New("the release is not signed with CertSmith's release key")
	}
	return nil
}
