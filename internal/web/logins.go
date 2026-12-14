package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/CautiousCapsLock/certsmith/internal/model"
	"github.com/CautiousCapsLock/certsmith/internal/plugin"
	"github.com/CautiousCapsLock/certsmith/internal/store"
	"github.com/CautiousCapsLock/certsmith/internal/targets"
)

// Saved logins: the settings for signing in to a server, shared by several targets.

func loginDescriptor() plugin.Descriptor { return plugin.Descriptor{Fields: targets.LoginFields()} }

func findLogin(db *model.DB, id string) int {
	for i := range db.Logins {
		if db.Logins[i].ID == id {
			return i
		}
	}
	return -1
}

// saveLogin makes or changes a login. FromTarget names a target whose stored secrets stand behind the
// placeholders, for saving the login of a target as a shared one.
func (s *Server) saveLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string            `json:"name"`
		Config     map[string]string `json:"config"`
		FromTarget string            `json:"from_target"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || strings.TrimSpace(in.Config["user"]) == "" {
		fail(w, 400, "a name and an account are required")
		return
	}
	d := loginDescriptor()
	cfg := map[string]string{}
	for _, f := range d.Fields { // only these settings, whatever else was sent
		cfg[f.Key] = in.Config[f.Key]
	}
	cfg, err := d.Validate(cfg)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	id := r.PathValue("id")
	err = s.St.Update(func(db *model.DB) error {
		for _, l := range db.Logins {
			if l.ID != id && strings.EqualFold(l.Name, in.Name) {
				return fmt.Errorf("there is already a login called %s", l.Name)
			}
		}
		var old map[string]string
		i := findLogin(db, id)
		switch {
		case id != "" && i < 0:
			return fmt.Errorf("not found")
		case id != "":
			old = db.Logins[i].Config
		default:
			for _, t := range db.Targets {
				if t.ID == in.FromTarget && t.Config["login"] == "" {
					old = t.Config
				}
			}
		}
		merged, err := s.merge(d, cfg, old)
		if err != nil {
			return err
		}
		l := model.Login{ID: id, Name: in.Name, Config: merged}
		if i >= 0 {
			db.Logins[i] = l
			return nil
		}
		l.ID = store.NewID()
		id = l.ID
		db.Logins = append(db.Logins, l)
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]any{"ok": true, "id": id})
}

func (s *Server) deleteLogin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.St.Update(func(db *model.DB) error {
		for _, t := range db.Targets {
			if t.Config["login"] == id {
				return fmt.Errorf("%s uses this login: give it another first", t.Name)
			}
		}
		i := findLogin(db, id)
		if i < 0 {
			return fmt.Errorf("not found")
		}
		db.Logins = append(db.Logins[:i], db.Logins[i+1:]...)
		return nil
	})
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
