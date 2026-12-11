package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 authenticator apps use HMAC-SHA1
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/CautiousCapsLock/certsmith/internal/model"
	"github.com/CautiousCapsLock/certsmith/internal/notify"
)

// Two-factor sign-in: a time-based code from an authenticator app (RFC 6238: HMAC-SHA1, 30 seconds,
// 6 digits), with ten one-time recovery codes for a lost phone. The key is sealed with the master key
// like every other secret. A code is accepted once only, and wrong codes count towards the same
// sign-in throttle as wrong passwords.

const (
	totpStep      = 30
	totpDigits    = 6
	recoveryCount = 10
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpAt(key []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, n%1_000_000)
}

// totpMatch returns the time step a code belongs to: now, or one step either side for a clock that is
// a little out. It returns 0 for a code that does not match.
func totpMatch(secret, code string, now time.Time) int64 {
	key, err := b32.DecodeString(secret)
	if err != nil || len(code) != totpDigits {
		return 0
	}
	cur := now.Unix() / totpStep
	for _, step := range []int64{cur, cur - 1, cur + 1} {
		if subtle.ConstantTimeCompare([]byte(totpAt(key, step)), []byte(code)) == 1 {
			return step
		}
	}
	return 0
}

// cleanCode takes a code as typed: spaces and dashes are dropped and letters are made upper case.
func cleanCode(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == ' ' || r == '-' || r == '\t':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, s)
}

func hashRecovery(code string) string {
	sum := sha256.Sum256([]byte("certsmith-recovery|" + cleanCode(code)))
	return hex.EncodeToString(sum[:])
}

// newRecoveryCodes returns codes to show once, like "K7QF-3MZP-X2", and their hashes to store.
func newRecoveryCodes() (show, hashes []string, err error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O or 1/I
	for range recoveryCount {
		raw := make([]byte, 10)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		var b strings.Builder
		for i, x := range raw {
			if i == 4 || i == 8 {
				b.WriteByte('-')
			}
			b.WriteByte(alphabet[int(x)%len(alphabet)])
		}
		show = append(show, b.String())
		hashes = append(hashes, hashRecovery(b.String()))
	}
	return show, hashes, nil
}

func hasTwoFactor(u model.User) bool { return u.TOTPSecret != "" }

// needsEnrolment reports whether a signed-in user must set up two-factor sign-in before anything else.
func (s *Server) needsEnrolment(u model.User) bool {
	return !hasTwoFactor(u) && s.St.Snapshot().Settings.RequireTwoFactor
}

// checkSecondFactor checks a code for a user who has two-factor sign-in: a code from the app, or one
// of the recovery codes, which is then used up. It reports how the user got in, for the audit log.
func (s *Server) checkSecondFactor(name, code string) (how string, ok bool) {
	code = cleanCode(code)
	now := time.Now()
	_ = s.St.Update(func(db *model.DB) error {
		for i := range db.Users {
			u := &db.Users[i]
			if u.Name != name || u.TOTPSecret == "" {
				continue
			}
			if len(code) == totpDigits {
				secret, err := s.Box.Unseal(u.TOTPSecret)
				if err != nil {
					return err
				}
				if step := totpMatch(secret, code, now); step != 0 && step > u.TOTPLastStep {
					u.TOTPLastStep, how, ok = step, "authenticator code", true
				}
				return nil
			}
			h := hashRecovery(code)
			for j, have := range u.RecoveryCodes {
				if subtle.ConstantTimeCompare([]byte(have), []byte(h)) == 1 {
					u.RecoveryCodes = append(u.RecoveryCodes[:j:j], u.RecoveryCodes[j+1:]...)
					how, ok = fmt.Sprintf("recovery code (%d left)", len(u.RecoveryCodes)), true
					return nil
				}
			}
		}
		return nil
	})
	return how, ok
}

// ---- handlers ---------------------------------------------------------------------------

// twoFactorSetup starts setting up two-factor sign-in for the signed-in user: a new key, shown as a QR
// code and as text. Nothing changes for sign-in until twoFactorEnable confirms a code from it.
func (s *Server) twoFactorSetup(w http.ResponseWriter, r *http.Request) {
	var in struct{ Confirm string }
	if !decode(w, r, &in) {
		return
	}
	me, ok := s.confirmSelf(w, r, in.Confirm)
	if !ok {
		return
	}
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		fail(w, 500, err.Error())
		return
	}
	secret := b32.EncodeToString(raw)
	if err := s.updateUser(me.Name, func(u *model.User) { u.TOTPPending = s.Box.Seal(secret) }); err != nil {
		fail(w, 500, err.Error())
		return
	}
	issuer := "CertSmith"
	if host := hostOnly(r.Host); host != "" {
		issuer = "CertSmith (" + host + ")"
	}
	uri := "otpauth://totp/" + url.PathEscape(issuer+":"+me.Name) + "?" + url.Values{
		"secret": {secret}, "issuer": {issuer}, "algorithm": {"SHA1"}, "digits": {strconv.Itoa(totpDigits)}, "period": {strconv.Itoa(totpStep)},
	}.Encode()
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	code.Scale = 6
	grouped := strings.TrimSpace(strings.Join(chunk(secret, 4), " "))
	writeJSON(w, map[string]string{"secret": grouped, "uri": uri, "qr": "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())})
}

func hostOnly(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return strings.Trim(h, "[]")
}

func chunk(s string, n int) []string {
	var out []string
	for len(s) > n {
		out = append(out, s[:n])
		s = s[n:]
	}
	return append(out, s)
}

// twoFactorEnable turns two-factor sign-in on once a code from the new key is entered, and returns the
// recovery codes, which are shown this once. The user's other sessions are signed out.
func (s *Server) twoFactorEnable(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	if !decode(w, r, &in) {
		return
	}
	me, ok := s.findUser(userFrom(r))
	if !ok {
		fail(w, http.StatusUnauthorized, "sign in required")
		return
	}
	keys := s.limitKeys(r, me.Name)
	if s.lim.blocked(keys...) {
		fail(w, http.StatusTooManyRequests, "too many failed attempts - try again in a few minutes")
		return
	}
	if me.TOTPPending == "" {
		fail(w, 400, "start again: there is no two-factor set-up in progress")
		return
	}
	secret, err := s.Box.Unseal(me.TOTPPending)
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	step := totpMatch(secret, cleanCode(in.Code), time.Now())
	if step == 0 {
		s.lim.fail(keys...)
		fail(w, 400, "that code does not match: check the phone's clock is right, and enter the code the app shows now")
		return
	}
	show, hashes, err := newRecoveryCodes()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	var updated model.User
	err = s.updateUser(me.Name, func(u *model.User) {
		u.TOTPSecret, u.TOTPPending, u.TOTPLastStep, u.RecoveryCodes = u.TOTPPending, "", step, hashes
		u.SessionsFrom = time.Now().Truncate(time.Second).Add(time.Second)
		updated = *u
	})
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	s.lim.reset(keys...)
	s.auditAs(r, me.Name, "user.two_factor_on", me.Name, "their other sessions were signed out")
	s.notifyAdmin(notify.TwoFactor, "[CertSmith] two-factor sign-in turned on", me.Name+" turned on two-factor sign-in.")
	s.issue(w, r, updated)
	writeJSON(w, map[string]any{"ok": true, "recovery_codes": show})
}

// twoFactorDisable turns the signed-in user's own two-factor sign-in off. It is refused while it is
// required for everyone.
func (s *Server) twoFactorDisable(w http.ResponseWriter, r *http.Request) {
	var in struct{ Confirm string }
	if !decode(w, r, &in) {
		return
	}
	me, ok := s.confirmSelf(w, r, in.Confirm)
	if !ok {
		return
	}
	if s.St.Snapshot().Settings.RequireTwoFactor {
		fail(w, 400, "two-factor sign-in is required for everyone: switch that off first")
		return
	}
	if err := s.updateUser(me.Name, clearTwoFactor); err != nil {
		fail(w, 500, err.Error())
		return
	}
	s.auditAs(r, me.Name, "user.two_factor_off", me.Name, "")
	s.notifyAdmin(notify.TwoFactor, "[CertSmith] two-factor sign-in turned off", me.Name+" turned off their two-factor sign-in.")
	writeJSON(w, map[string]bool{"ok": true})
}

// twoFactorRecovery replaces the signed-in user's recovery codes with new ones.
func (s *Server) twoFactorRecovery(w http.ResponseWriter, r *http.Request) {
	var in struct{ Confirm string }
	if !decode(w, r, &in) {
		return
	}
	me, ok := s.confirmSelf(w, r, in.Confirm)
	if !ok {
		return
	}
	if !hasTwoFactor(me) {
		fail(w, 400, "two-factor sign-in is not on for your account")
		return
	}
	show, hashes, err := newRecoveryCodes()
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	if err := s.updateUser(me.Name, func(u *model.User) { u.RecoveryCodes = hashes }); err != nil {
		fail(w, 500, err.Error())
		return
	}
	s.auditAs(r, me.Name, "user.recovery_codes", me.Name, "new recovery codes; the old ones no longer work")
	writeJSON(w, map[string]any{"ok": true, "recovery_codes": show})
}

// resetUserTwoFactor removes another user's two-factor sign-in, for a lost phone and no recovery codes.
// Their sessions end; if two-factor sign-in is required, they set it up again when they next sign in.
func (s *Server) resetUserTwoFactor(w http.ResponseWriter, r *http.Request) {
	var in struct{ Confirm string }
	if !decode(w, r, &in) {
		return
	}
	me, ok := s.confirmSelf(w, r, in.Confirm)
	if !ok {
		return
	}
	name := strings.ToLower(r.PathValue("name"))
	if name == me.Name {
		fail(w, 400, "turn your own two-factor sign-in off under Your two-factor sign-in")
		return
	}
	err := s.updateUser(name, func(u *model.User) {
		clearTwoFactor(u)
		u.SessionsFrom = time.Now().Truncate(time.Second).Add(time.Second)
	})
	if err != nil {
		fail(w, 404, err.Error())
		return
	}
	s.auditAs(r, me.Name, "user.two_factor_reset", name, "their sessions were signed out")
	s.notifyAdmin(notify.TwoFactor, "[CertSmith] two-factor sign-in reset", me.Name+" removed the two-factor sign-in of "+name+".")
	writeJSON(w, map[string]bool{"ok": true})
}

// requireTwoFactor switches the rule that everyone must use two-factor sign-in. Turning it on needs the
// user's own two-factor sign-in to be on already, so nobody shuts themselves into the set-up screen.
func (s *Server) requireTwoFactor(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Required bool
		Confirm  string
	}
	if !decode(w, r, &in) {
		return
	}
	me, ok := s.confirmSelf(w, r, in.Confirm)
	if !ok {
		return
	}
	if in.Required && !hasTwoFactor(me) {
		fail(w, 400, "set up your own two-factor sign-in first")
		return
	}
	err := s.St.Update(func(db *model.DB) error {
		db.Settings.RequireTwoFactor = in.Required
		return nil
	})
	if err != nil {
		fail(w, 500, err.Error())
		return
	}
	state := "off"
	if in.Required {
		state = "on"
	}
	s.auditAs(r, me.Name, "settings.require_two_factor", "", "turned "+state)
	s.notifyAdmin(notify.TwoFactor, "[CertSmith] two-factor sign-in requirement "+state,
		me.Name+" turned "+state+" the rule that every user must use two-factor sign-in.")
	writeJSON(w, map[string]bool{"ok": true})
}

func clearTwoFactor(u *model.User) {
	u.TOTPSecret, u.TOTPPending, u.TOTPLastStep, u.RecoveryCodes = "", "", 0, nil
}

func (s *Server) updateUser(name string, f func(*model.User)) error {
	return s.St.Update(func(db *model.DB) error {
		for i := range db.Users {
			if db.Users[i].Name == name {
				f(&db.Users[i])
				return nil
			}
		}
		return errors.New("user not found")
	})
}
