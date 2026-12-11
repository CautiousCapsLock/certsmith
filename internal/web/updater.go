package web

import (
	"net/http"
	"os"
	"strings"

	"github.com/CautiousCapsLock/certsmith/internal/model"
	"github.com/CautiousCapsLock/certsmith/internal/update"
)

// canUpdate reports whether the page can offer to install an update.
func (s *Server) canUpdate() bool {
	if s.UpdaterUnit == "" {
		return false
	}
	_, err := os.Stat(s.UpdaterUnit)
	return err == nil
}

// useTestBuilds passes the setting on to the checker.
func (s *Server) useTestBuilds() {
	var on bool
	s.St.View(func(db *model.DB) { on = db.Settings.TestBuilds })
	s.Updates.SetTestBuilds(on)
}

// applyUpdate asks the updater for the version the last check found, and no other. It takes the user's own
// password, and waits for nothing: the page follows the status.
func (s *Server) applyUpdate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Version string `json:"version"`
		Confirm string `json:"confirm"`
	}
	if !decode(w, r, &in) {
		return
	}
	if _, ok := s.confirmSelf(w, r, in.Confirm); !ok {
		return
	}
	if s.Updates == nil || !s.canUpdate() {
		fail(w, http.StatusConflict, "this installation cannot update itself: run the install command on the server")
		return
	}
	if info := s.Updates.Last(); !info.Available || in.Version != info.Latest {
		fail(w, http.StatusConflict, "that version is not the one on offer: check for updates again")
		return
	}
	busy := ""
	s.St.View(func(db *model.DB) {
		for _, c := range db.Certificates {
			if c.Issuing {
				busy = c.Name + " is being issued"
			}
		}
		for _, t := range db.Targets {
			if t.Deploying {
				busy = t.Name + " is being deployed to"
			}
		}
	})
	if busy != "" {
		fail(w, http.StatusConflict, busy+": try again when it has finished")
		return
	}
	if err := update.WriteRequest(s.DataDir, in.Version); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "update.apply", "software", "version "+strings.TrimPrefix(in.Version, "v")+" (running "+s.Version+")")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]bool{"started": true})
}

// updateStatus answers how the latest update is going, and which version is running.
func (s *Server) updateStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"version": s.Version, "status": update.ReadStatus(update.StatusFile)})
}
