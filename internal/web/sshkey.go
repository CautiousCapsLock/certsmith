package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"

	"github.com/CautiousCapsLock/certsmith/internal/targets"
)

// sshKey makes the key pair for a Linux target. The private key is answered sealed, exactly as it will be
// stored, so it never leaves the server in clear. The helper's checksum goes with it, so the administrator
// can check what they are about to run as root.
func (s *Server) sshKey(w http.ResponseWriter, r *http.Request) {
	private, public, err := targets.GenerateSSHKey("certsmith")
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	helper, err := staticFS.ReadFile("static/certsmith-install.sh")
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	sum := sha256.Sum256(helper)
	writeJSON(w, map[string]string{"private_key": s.Box.Seal(private), "public_key": public, "helper_sha256": hex.EncodeToString(sum[:])})
}
