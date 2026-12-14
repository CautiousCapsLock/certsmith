package store

import (
	"strings"
	"testing"

	"github.com/CautiousCapsLock/certsmith/internal/model"
)

// Refused sign-ins, which anyone who can reach the page can cause, never push administrators' actions out
// of the audit log, and no entry is larger than a few hundred bytes. Security audit 2026-12-14.
func TestSigninFailuresCannotCrowdOutTheAuditLog(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.AddAudit(model.AuditEntry{User: "admin", Action: "user.create", Subject: "bob"})
	for i := 0; i < maxSigninFailures+100; i++ {
		s.AddAudit(model.AuditEntry{Action: "signin.failed", Subject: strings.Repeat("<", 5000)})
	}
	failures, kept := 0, false
	for _, a := range s.Snapshot().Audit {
		if a.Action == "signin.failed" {
			failures++
			if len(a.Subject) > 400 {
				t.Fatalf("an entry of %d bytes was kept", len(a.Subject))
			}
		}
		kept = kept || a.Action == "user.create"
	}
	if failures > maxSigninFailures || !kept {
		t.Errorf("%d sign-in failures kept (most %d); the administrator's entry kept: %v", failures, maxSigninFailures, kept)
	}
}
