// Command sign signs a release's SHA256SUMS, in the release workflow.
//
//	go run ./scripts/sign FILE       writes FILE.sig, with the key in RELEASE_SIGNING_KEY
//	go run ./scripts/sign -generate  writes a new public key to internal/update/release.pub and prints the
//	                                 private key, to be piped into "gh secret set RELEASE_SIGNING_KEY"
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/CautiousCapsLock/certsmith/internal/update"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sign:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: sign FILE | sign -generate")
	}
	if os.Args[1] == "-generate" {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		if err := os.WriteFile("internal/update/release.pub", []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Print(base64.StdEncoding.EncodeToString(priv.Seed()))
		return nil
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("RELEASE_SIGNING_KEY")))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("RELEASE_SIGNING_KEY is not set, or is not a signing key")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	// a release its own program would not trust must not be published
	pub, err := update.ReleaseKey()
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	sig := update.Sign(priv, sums)
	if err := update.Verify(pub, sums, sig); err != nil {
		return fmt.Errorf("RELEASE_SIGNING_KEY does not belong to the public key")
	}
	return os.WriteFile(os.Args[1]+".sig", sig, 0o644)
}
