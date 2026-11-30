package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"testing"

	"keelauth/internal/module/phone"
)

// TestSelfPhone: the other application starts a phone enrolment for the person (docs/04 §9),
// asks whether the phone has scanned with the enrolment's id alone, and the person's status
// lists the phone afterwards. Not without the person's password, not with a key that is not
// self_service, not with the module off.
func TestSelfPhone(t *testing.T) {
	r, _ := newNativeRig(t)
	r.ok("POST", "/v1/users", map[string]any{"name": "erin", "password": "first-pass-1234"})
	key := "Bearer " + r.ok("POST", "/v1/sync/keys", map[string]any{"name": "portal", "all": true, "self_service": true})["key"].(string)
	plain := "Bearer " + r.ok("POST", "/v1/sync/keys", map[string]any{"name": "nas", "all": true})["key"].(string)
	me := map[string]any{"name": "erin", "password": "first-pass-1234"}
	if c, out, _ := r.call("POST", "/v1/sync/self/phone", key, me); c != 409 || out["code"] != "phone_off" {
		t.Fatalf("module off: %d %v", c, out)
	}
	r.ok("PUT", "/v1/modules/phone", map[string]any{"enabled": true})
	if c, _, _ := r.call("POST", "/v1/sync/self/phone", plain, me); c != 403 {
		t.Fatalf("a key without self_service: %d", c)
	}
	if c, _, _ := r.call("POST", "/v1/sync/self/phone", key, map[string]any{"name": "erin", "password": "wrong"}); c != 401 {
		t.Fatalf("wrong password: %d", c)
	}
	c, st, _ := r.call("POST", "/v1/sync/self", key, me)
	if c != 200 || st["phone_module"] != true || len(st["phones"].([]any)) != 0 {
		t.Fatalf("status before: %d %v", c, st)
	}
	c, e, _ := r.call("POST", "/v1/sync/self/phone", key, me)
	if c != 200 || e["url"] == nil || e["qr"] == nil {
		t.Fatalf("start: %d %v", c, e)
	}
	id := e["id"].(string)
	if c, _, _ := r.call("GET", "/v1/sync/self/phone/"+id, plain, nil); c != 403 {
		t.Fatalf("state with a key without self_service: %d", c)
	}
	if c, out, _ := r.call("GET", "/v1/sync/self/phone/"+id, key, nil); c != 200 || out["state"] == "done" || out["phone"] != nil {
		t.Fatalf("state before the scan: %d %v", c, out)
	}
	// the phone scans
	u, _ := url.Parse(e["url"].(string))
	code := u.Query().Get("c")
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if c, out, _ := r.call("POST", "/phone/enroll", "none", map[string]any{"code": code, "name": "Erin's iPhone", "platform": "ios",
		"key": phone.EncodeKey(&priv.PublicKey), "sig": phone.Sign(priv, "keelauth-enroll\n"+r.s.Origin()+"\n"+code)}); c != 200 || out["user"] != "erin" {
		t.Fatalf("the phone: %d %v", c, out)
	}
	c, out, _ := r.call("GET", "/v1/sync/self/phone/"+id, key, nil)
	if c != 200 || out["phone"] == nil {
		t.Fatalf("state after the scan: %d %v", c, out)
	}
	t.Logf("state after the scan: %v", out["state"])
	if _, st, _ = r.call("POST", "/v1/sync/self", key, me); len(st["phones"].([]any)) != 1 {
		t.Fatalf("status after: %v", st)
	}
}
