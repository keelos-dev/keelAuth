package auth

import (
	"strings"
	"testing"
	"time"

	"keelauth/internal/module/totp"
)

// docs/09: an account with an authenticator whose password an administrator reset logs in
// through a self_service gateway. One code for the whole visit, as a person types it once:
// verify uses it up and answers setup_needed with what is missing and a setup ticket; the
// self calls take the ticket in place of the code. No fresh() here: the calls of one login
// fall in the same time step, as they do for real.
func TestResetWithAuthenticator(t *testing.T) {
	r, _ := newNativeRig(t)
	now := time.Date(2026, 12, 4, 3, 44, 10, 0, time.UTC) // early in a 30-second step
	r.s.Now = func() time.Time { return now }
	r.ok("PUT", "/v1/modules/totp", map[string]any{"enabled": true})
	r.ok("POST", "/v1/users", map[string]any{"name": "gina", "password": "gina-start-4821", "must_change": false})
	t.Cleanup(func() { totpMu.Lock(); delete(totpLast, "gina"); totpMu.Unlock(); setupDrop("gina") })
	k := r.ok("POST", "/v1/sync/keys", map[string]any{"name": "portal", "group": "telework", "secrets": false, "require_totp": true, "self_service": true})
	key := "Bearer " + k["key"].(string)
	other := "Bearer " + r.ok("POST", "/v1/sync/keys", map[string]any{"name": "portal2", "group": "telework", "secrets": false, "require_totp": true, "self_service": true})["key"].(string)
	r.ok("PATCH", "/v1/groups/telework", map[string]any{"members": []string{"gina"}})
	call := func(auth, path string, body map[string]any) (int, map[string]any) {
		c, out, _ := r.call("POST", path, auth, body)
		return c, out
	}
	pw := "gina-start-4821"
	me := func(extra map[string]any) map[string]any {
		b := map[string]any{"name": "gina", "password": pw}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	// the authenticator, set up through the gateway (no code asked yet: there is none)
	c, out := call(key, "/v1/sync/verify", me(nil))
	if c != 403 || out["code"] != "setup_needed" || strings.Join(toStrings(out["needs"]), ",") != "totp" {
		t.Fatalf("verify before the authenticator: %d %v", c, out)
	}
	c, en := call(key, "/v1/sync/self/totp", me(nil))
	if c != 200 {
		t.Fatalf("totp start: %d %v", c, en)
	}
	secret := en["secret"].(string)
	good := func() string { c, _ := totp.Code(secret, totp.Step(now)); return c }
	if c, out := call(key, "/v1/sync/self/totp/confirm", me(map[string]any{"new_code": good()})); c != 200 || len(toStrings(out["needs"])) != 0 {
		t.Fatalf("totp confirm: %d %v", c, out)
	}
	now = now.Add(time.Minute)
	if c, out := call(key, "/v1/sync/verify", me(map[string]any{"code": good()})); c != 200 {
		t.Fatalf("a normal login: %d %v", c, out)
	}

	// the administrator resets the password (must_change, as the page does)
	pw = "gina-reset-7310"
	r.ok("POST", "/v1/users/gina/password", map[string]any{"password": pw, "must_change": true})
	now = now.Add(time.Minute)
	code := good()

	// verify: right password and code, not finished; the answer says what is missing and
	// carries the ticket
	c, out = call(key, "/v1/sync/verify", me(map[string]any{"code": code}))
	ticket, _ := out["setup_ticket"].(string)
	if c != 403 || out["code"] != "setup_needed" || strings.Join(toStrings(out["needs"]), ",") != "password" ||
		out["must_change"] != true || out["totp"] != true || out["password_rules"] == nil || ticket == "" || out["setup_ticket_expires_s"] == nil {
		t.Fatalf("verify after the reset: %d %v", c, out)
	}
	// an old gateway asks self with the same code: refused (a code passes once), and not
	// counted as a wrong try
	for i := 0; i < 6; i++ {
		if c, out := call(key, "/v1/sync/self", me(map[string]any{"code": code})); c != 401 || out["code"] != "bad_code" {
			t.Fatalf("self with the used code, no ticket: %d %v", c, out)
		}
	}
	if r.s.sessions.blocked("gina", now) {
		t.Fatal("asking again with the code just used counted as wrong tries")
	}
	// the ticket belongs to this key, this account
	if c, out := call(other, "/v1/sync/self", me(map[string]any{"setup_ticket": ticket})); c != 401 || out["code"] != "totp_required" {
		t.Fatalf("the ticket through another key: %d %v", c, out)
	}
	// the ticket does not stand for the password
	if c, out := call(key, "/v1/sync/self", map[string]any{"name": "gina", "password": "wrong-pass-0000", "setup_ticket": ticket}); c != 401 || out["code"] != "bad_login" {
		t.Fatalf("the ticket with a wrong password: %d %v", c, out)
	}
	r.s.sessions.ok("gina")
	// with the ticket: the status, then the new password (the same code typed again does no harm)
	if c, out := call(key, "/v1/sync/self", me(map[string]any{"setup_ticket": ticket})); c != 200 || strings.Join(toStrings(out["needs"]), ",") != "password" {
		t.Fatalf("self with the ticket: %d %v", c, out)
	}
	c, out = call(key, "/v1/sync/self/password", me(map[string]any{"setup_ticket": ticket, "code": code, "new_password": "gina-own-5592"}))
	if c != 200 || out["must_change"] != false || len(toStrings(out["needs"])) != 0 {
		t.Fatalf("password change with the ticket: %d %v", c, out)
	}
	pw = "gina-own-5592"
	// done: the ticket is gone, the code is still used up for another login
	if c, out := call(key, "/v1/sync/self", me(map[string]any{"setup_ticket": ticket})); c != 401 || out["code"] != "totp_required" {
		t.Fatalf("the ticket after setting up: %d %v", c, out)
	}
	if c, out := call(key, "/v1/sync/verify", me(map[string]any{"code": code})); c != 401 || out["code"] != "bad_code" {
		t.Fatalf("the same code for a second login: %d %v", c, out)
	}
	// the next code: in, with the authenticator she had all along
	now = now.Add(30 * time.Second)
	if c, out := call(key, "/v1/sync/verify", me(map[string]any{"code": good()})); c != 200 || out["name"] != "gina" || out["totp"] != true {
		t.Fatalf("login after the change: %d %v", c, out)
	}

	// a ticket expires
	pw = "gina-reset-8846"
	r.ok("POST", "/v1/users/gina/password", map[string]any{"password": pw, "must_change": true})
	now = now.Add(time.Minute)
	_, out = call(key, "/v1/sync/verify", me(map[string]any{"code": good()}))
	ticket, _ = out["setup_ticket"].(string)
	now = now.Add(setupTicketTTL + time.Second)
	if c, out := call(key, "/v1/sync/self", me(map[string]any{"setup_ticket": ticket})); c != 401 || out["code"] != "totp_required" {
		t.Fatalf("an expired ticket: %d %v", c, out)
	}
	if c, out := call(key, "/v1/sync/self", me(map[string]any{"code": good()})); c != 200 {
		t.Fatalf("a new code after the ticket expired: %d %v", c, out)
	}
}
