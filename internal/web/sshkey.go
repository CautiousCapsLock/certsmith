package web

import (
	"net/http"

	"github.com/CautiousCapsLock/certsmith/internal/targets"
)

// sshKey makes the key pair for a server reached over SSH. The private key is answered sealed, exactly as
// it will be stored, so it never leaves this server in clear.
func (s *Server) sshKey(w http.ResponseWriter, r *http.Request) {
	private, public, err := targets.GenerateSSHKey("certsmith")
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]string{"private_key": s.Box.Seal(private), "public_key": public})
}
