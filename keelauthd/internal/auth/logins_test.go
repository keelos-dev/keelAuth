package auth

import (
	"testing"
)

// The login record and the lockouts (docs/08).
func TestLoginRecord(t *testing.T) {
	r, _ := newNativeRig(t)
	r.ok("POST", "/v1/users", map[string]any{"name": "alice", "password": "orange-kettle-7", "groups": []string{AdminGroup}})
	r.ok("POST", "/v1/users", map[string]any{"name": "bob", "password": "purple-ladder-3"})
	bad := func(name, pw string, want int, wantCode string) {
		t.Helper()
		if code, out, _ := r.call("POST", "/login", "none", map[string]any{"name": name, "password": pw}); code != want || out["code"] != wantCode {
			t.Fatalf("login %s: %d %v", name, code, out)
		}
	}
	if code, out, _ := r.call("POST", "/login", "none", map[string]any{"name": "alice", "password": "orange-kettle-7"}); code != 200 {
		t.Fatalf("login: %d %v", code, out)
	}
	bad("nobody", "x", 401, "bad_login")
	bad("My Password 1!", "x", 401, "bad_login") // not the form of a name: never kept
	for i := 0; i < failLimit; i++ {
		bad("bob", "wrong", 401, "bad_login")
	}
	bad("bob", "purple-ladder-3", 429, "too_many") // the right password, but he waits
	bad("bob", "purple-ladder-3", 429, "too_many") // within the minute: one entry
	// a sync key's verify shares the counter and is recorded with the key's name
	k := r.ok("POST", "/v1/sync/keys", map[string]any{"name": "portal", "all": true, "secrets": false})
	key := "Bearer " + k["key"].(string)
	// "client": where the person sat, as the gateway says; kept beside the gateway's own address
	if code, out, _ := r.call("POST", "/v1/sync/verify", key, map[string]any{"name": "bob", "password": "purple-ladder-3", "client": " 198.51.100.7 "}); code != 429 {
		t.Fatalf("verify while locked: %d %v", code, out)
	}
	if x := r.ok("GET", "/v1/logins?limit=1", nil)["logins"].([]any)[0].(map[string]any); x["client"] != "198.51.100.7" || x["from"] == "" || x["from"] == x["client"] {
		t.Fatalf("client: %v", x)
	}
	if got := clientAddr("<b>x</b>"); got != "" { // not an address: left out
		t.Fatalf("clientAddr: %q", got)
	}

	all := r.ok("GET", "/v1/logins", nil)
	es := all["logins"].([]any)
	if len(es) != 1+1+failLimit+1+1 || all["more"] != false {
		t.Fatalf("%d entries: %v", len(es), all)
	}
	first := es[0].(map[string]any) // newest first
	if first["entry"] != "verify" || first["via"] != "portal" || first["why"] != "locked" || first["name"] != "bob" {
		t.Fatalf("newest: %v", first)
	}
	fails := r.ok("GET", "/v1/logins?ok=false&name=bob&entry=web", nil)["logins"].([]any)
	if len(fails) != failLimit+1 || fails[0].(map[string]any)["why"] != "locked" || fails[1].(map[string]any)["why"] != "bad_password" {
		t.Fatalf("bob's failures: %v", fails)
	}
	if x := r.ok("GET", "/v1/logins?q=obo", nil)["logins"].([]any); len(x) != 1 || x[0].(map[string]any)["why"] != "no_account" {
		t.Fatalf("q: %v", x)
	}
	oks := r.ok("GET", "/v1/logins?ok=true", nil)["logins"].([]any)
	if len(oks) != 1 || oks[0].(map[string]any)["name"] != "alice" || oks[0].(map[string]any)["from"] == "" {
		t.Fatalf("successes: %v", oks)
	}
	// pages
	p1 := r.ok("GET", "/v1/logins?limit=2", nil)
	if len(p1["logins"].([]any)) != 2 || p1["more"] != true {
		t.Fatalf("page: %v", p1)
	}
	before := p1["logins"].([]any)[1].(map[string]any)["t"].(string)
	if p2 := r.ok("GET", "/v1/logins?limit=100&before="+before, nil); len(p2["logins"].([]any)) != len(es)-2 {
		t.Fatalf("page 2: %v", p2)
	}
	if code, _, _ := r.call("GET", "/v1/logins?ok=maybe", "", nil); code != 400 {
		t.Fatalf("ok=maybe: %d", code)
	}

	// the user list: who waits, the last success and failure
	for _, u := range r.ok("GET", "/v1/users", nil)["users"].([]any) {
		u := u.(map[string]any)
		switch u["name"] {
		case "alice":
			if u["last_login"] == nil || u["locked_seconds"] != nil || u["last_fail"] != nil {
				t.Fatalf("alice: %v", u)
			}
		case "bob":
			if u["last_login"] != nil || u["last_fail"].(map[string]any)["why"] != "locked" || u["locked_seconds"].(float64) < 1 {
				t.Fatalf("bob: %v", u)
			}
		}
	}
	// the lockouts, and lifting one
	ls := r.ok("GET", "/v1/lockouts", nil)["lockouts"].([]any)
	if len(ls) != 1 {
		t.Fatalf("lockouts: %v", ls)
	}
	if l := ls[0].(map[string]any); l["key"] != "bob" || l["kind"] != "account" || l["entry"] != "web" || l["seconds"].(float64) < 1 || l["seconds"].(float64) > failWait.Seconds()+1 {
		t.Fatalf("lockout: %v", l)
	}
	if code, out, _ := r.call("DELETE", "/v1/lockouts?key=alice", "", nil); code != 404 || out["code"] != "not_locked" {
		t.Fatalf("alice is not locked: %d %v", code, out)
	}
	r.ok("DELETE", "/v1/lockouts?key=bob", nil)
	if ls := r.ok("GET", "/v1/lockouts", nil)["lockouts"].([]any); len(ls) != 0 {
		t.Fatalf("after: %v", ls)
	}
	if code, out, _ := r.call("POST", "/login", "none", map[string]any{"name": "bob", "password": "purple-ladder-3"}); code != 200 {
		t.Fatalf("bob after the lift: %d %v", code, out)
	}
	// only administrators read the record: bob's page session does not
	if code, _, _ := r.call("GET", "/v1/logins", "none", nil); code != 401 {
		t.Fatalf("no login: %d", code)
	}
	// a deleted account's last login does not pass to a new one of the same name
	r.ok("DELETE", "/v1/users/bob", nil)
	r.ok("POST", "/v1/users", map[string]any{"name": "bob", "password": "purple-ladder-3"})
	if u := r.ok("GET", "/v1/users/bob", nil); u["last_login"] != nil {
		t.Fatalf("new bob: %v", u)
	}
}
