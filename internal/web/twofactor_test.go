package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1, cut to six digits.
func TestTOTPMatchesTheRFCVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for step, want := range map[int64]string{59 / 30: "287082", 1111111109 / 30: "081804", 1234567890 / 30: "005924"} {
		if got := totpAt(key, step); got != want {
			t.Errorf("step %d = %s, want %s", step, got, want)
		}
	}
	secret := b32.EncodeToString(key)
	if totpMatch(secret, "287082", time.Unix(59, 0)) != 1 || totpMatch(secret, "287082", time.Unix(200, 0)) != 0 {
		t.Error("a code matches its own step and the ones beside it only")
	}
	if cleanCode(" 287 082 ") != "287082" || cleanCode("k7qf-3mzp-x2") != cleanCode("K7QF3MZPX2") {
		t.Error("codes are compared without spaces, dashes or case")
	}
}

// codeFor makes the code an authenticator app would show for the key, at a step from now.
func codeFor(t *testing.T, grouped string, offset int64) string {
	t.Helper()
	key, err := b32.DecodeString(strings.ReplaceAll(grouped, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return totpAt(key, time.Now().Unix()/totpStep+offset)
}

func TestTwoFactorSignInFromSetUpToRecovery(t *testing.T) {
	srv, ws := newTestServer(t)
	c := setupAndLogin(t, srv)

	// setting up needs the password, and changes nothing until a code is confirmed
	if code, _, _ := call(t, c, "POST", srv.URL+"/api/2fa/setup", map[string]string{"confirm": "wrong password!"}, false, nil); code != 403 {
		t.Fatalf("set-up with a wrong password = %d", code)
	}
	code, body, _ := call(t, c, "POST", srv.URL+"/api/2fa/setup", map[string]string{"confirm": pw1}, false, nil)
	var setup struct{ Secret, URI, QR string }
	_ = json.Unmarshal([]byte(body), &setup)
	if code != 200 || !strings.HasPrefix(setup.QR, "data:image/png;base64,") || !strings.HasPrefix(setup.URI, "otpauth://totp/") {
		t.Fatal(code, body)
	}
	if u, _ := ws.findUser("admin"); hasTwoFactor(u) || u.TOTPPending == "" || strings.Contains(u.TOTPPending, strings.ReplaceAll(setup.Secret, " ", "")) {
		t.Fatal("a pending key is stored sealed, and is not yet in use")
	}
	if _, c2 := loginAs(t, srv, "admin", pw1); c2 != 200 {
		t.Fatal("a password alone still signs in before the set-up is confirmed")
	}
	if code, _, _ := call(t, c, "POST", srv.URL+"/api/2fa/enable", map[string]string{"code": "000000"}, false, nil); code != 400 {
		t.Fatal("a wrong code must not turn it on")
	}
	now := codeFor(t, setup.Secret, 0)
	code, body, _ = call(t, c, "POST", srv.URL+"/api/2fa/enable", map[string]string{"code": now}, false, nil)
	var on struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	_ = json.Unmarshal([]byte(body), &on)
	if code != 200 || len(on.RecoveryCodes) < 8 {
		t.Fatal(code, body)
	}
	// this browser stays signed in
	if code, _, _ := call(t, c, "GET", srv.URL+"/api/state", nil, false, nil); code != 200 {
		t.Fatal("the browser that turned it on must stay signed in", code)
	}
	if code, body, _ := call(t, c, "GET", srv.URL+"/api/state", nil, false, nil); code != 200 || !strings.Contains(body, `"two_factor":true`) {
		t.Fatal("the user list must show two-factor sign-in is on", body)
	}

	// a password alone is now a question, not a sign-in, and not counted as a failure
	c2 := newClient()
	code, body, _ = call(t, c2, "POST", srv.URL+"/api/login", creds("admin", pw1), false, nil)
	if code != 401 || !strings.Contains(body, `"two_factor":true`) {
		t.Fatal(code, body)
	}
	// the code used to turn it on cannot be used again
	login := func(code string) (int, string) {
		st, b, _ := call(t, c2, "POST", srv.URL+"/api/login", map[string]string{"username": "admin", "password": pw1, "code": code}, false, nil)
		return st, b
	}
	if st, b := login(now); st != 401 || !strings.Contains(b, `"two_factor":true`) {
		t.Fatal("a code must not be accepted twice", st, b)
	}
	if st, b := login(codeFor(t, setup.Secret, 1)); st != 200 {
		t.Fatal(st, b)
	}
	// a wrong password with a right code is still refused, the same way as ever
	if st, b, _ := call(t, newClient(), "POST", srv.URL+"/api/login", map[string]string{"username": "admin", "password": pw2, "code": codeFor(t, setup.Secret, -1)}, false, nil); st != 401 || strings.Contains(b, "two_factor") {
		t.Fatal(st, b)
	}

	// HTTP basic is refused for a user with two-factor sign-in
	if st, _, _ := call(t, newClient(), "GET", srv.URL+"/api/state", nil, false, func(r *http.Request) { r.SetBasicAuth("admin", pw1) }); st != 401 {
		t.Fatal("basic auth must be refused when two-factor sign-in is on", st)
	}

	// a recovery code works once
	rc := strings.ToLower(on.RecoveryCodes[0])
	c3 := newClient()
	if st, b, _ := call(t, c3, "POST", srv.URL+"/api/login", map[string]string{"username": "admin", "password": pw1, "code": rc}, false, nil); st != 200 {
		t.Fatal("a recovery code must sign in", st, b)
	}
	if st, _, _ := call(t, newClient(), "POST", srv.URL+"/api/login", map[string]string{"username": "admin", "password": pw1, "code": rc}, false, nil); st != 401 {
		t.Fatal("a recovery code must be used up")
	}
	if u, _ := ws.findUser("admin"); len(u.RecoveryCodes) != len(on.RecoveryCodes)-1 {
		t.Fatal("one recovery code should be gone")
	}

	// turning it off needs the password
	if st, _, _ := call(t, c3, "POST", srv.URL+"/api/2fa/disable", map[string]string{"confirm": pw1}, false, nil); st != 200 {
		t.Fatal(st)
	}
	if _, st := loginAs(t, srv, "admin", pw1); st != 200 {
		t.Fatal("with it off, a password signs in again")
	}
}

func TestRequiringTwoFactorSendsUsersToSetUpAndKeepsSettingsFromChangingIt(t *testing.T) {
	srv, ws := newTestServer(t)
	admin := setupAndLogin(t, srv)
	if st, _, _ := call(t, admin, "POST", srv.URL+"/api/users", map[string]string{"username": "bob", "password": pw2, "confirm": pw1}, false, nil); st != 200 {
		t.Fatal(st)
	}
	// nobody can require it without having it themselves
	if st, _, _ := call(t, admin, "POST", srv.URL+"/api/2fa/require", map[string]any{"required": true, "confirm": pw1}, false, nil); st != 400 {
		t.Fatal("requiring it without having it must be refused", st)
	}
	_, body, _ := call(t, admin, "POST", srv.URL+"/api/2fa/setup", map[string]string{"confirm": pw1}, false, nil)
	var setup struct{ Secret string }
	_ = json.Unmarshal([]byte(body), &setup)
	if st, b, _ := call(t, admin, "POST", srv.URL+"/api/2fa/enable", map[string]string{"code": codeFor(t, setup.Secret, 0)}, false, nil); st != 200 {
		t.Fatal(st, b)
	}
	if st, _, _ := call(t, admin, "POST", srv.URL+"/api/2fa/require", map[string]any{"required": true, "confirm": pw1}, false, nil); st != 200 {
		t.Fatal(st)
	}

	// saving the settings form cannot switch it off
	s := ws.St.Snapshot().Settings
	s.RequireTwoFactor = false
	if st, b, _ := call(t, admin, "PUT", srv.URL+"/api/settings", s, false, nil); st != 200 || !ws.St.Snapshot().Settings.RequireTwoFactor {
		t.Fatal("PUT /api/settings must keep the requirement", st, b)
	}

	// bob signs in with his password, and can only set up two-factor sign-in
	bob, st := loginAs(t, srv, "bob", pw2)
	if st != 200 {
		t.Fatal(st)
	}
	if _, b, _ := call(t, bob, "GET", srv.URL+"/api/session", nil, false, nil); !strings.Contains(b, `"state":"enrol"`) {
		t.Fatal(b)
	}
	if st, b, _ := call(t, bob, "GET", srv.URL+"/api/state", nil, false, nil); st != 403 || !strings.Contains(b, `"enrol":true`) {
		t.Fatal("everything but the set-up must wait", st, b)
	}
	if st, _, _ := call(t, bob, "POST", srv.URL+"/api/2fa/setup", map[string]string{"confirm": pw2}, false, nil); st != 200 {
		t.Fatal("the set-up must be allowed", st)
	}
	// and nobody gets in with basic auth while it is required
	if st, _, _ := call(t, newClient(), "GET", srv.URL+"/api/state", nil, false, func(r *http.Request) { r.SetBasicAuth("bob", pw2) }); st != 401 {
		t.Fatal("basic auth must be refused while two-factor sign-in is required", st)
	}
	// bob cannot turn his own off while it is required; an admin reset clears it and signs him out
	if st, _, _ := call(t, admin, "POST", srv.URL+"/api/users/bob/2fa/reset", map[string]string{"confirm": pw1}, false, nil); st != 200 {
		t.Fatal(st)
	}
	if st, _, _ := call(t, admin, "POST", srv.URL+"/api/2fa/disable", map[string]string{"confirm": pw1}, false, nil); st != 400 {
		t.Fatal("turning your own off while it is required must be refused", st)
	}
	if st, _, _ := call(t, admin, "POST", srv.URL+"/api/2fa/require", map[string]any{"required": false, "confirm": pw1}, false, nil); st != 200 || ws.St.Snapshot().Settings.RequireTwoFactor {
		t.Fatal(st)
	}
}
