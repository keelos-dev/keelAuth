package auth

import (
	"strings"
	"testing"

	"keelauth/internal/module/meet"
	"keelauth/internal/secret"
)

// The meeting module (docs/02 §9.9): only a sync key made with meeting may ask; the module
// must be on and know the meeting server; who may start a meeting goes by the meeting
// service's group, who the key may ask for by the key's own; what is signed is what the
// meeting server reads (internal/module/meet has keelMeet's own vectors for that).
func TestMeeting(t *testing.T) {
	r, _ := newNativeRig(t)
	r.s.openUnbound = false // as a real one: a service nobody chose a group for is closed
	r.ok("POST", "/v1/users", map[string]any{"name": "hana", "display_name": "山田 花子", "password": "hana-pass-1234"})
	r.ok("POST", "/v1/users", map[string]any{"name": "ken", "password": "ken-pass-12345"})
	r.ok("POST", "/v1/users", map[string]any{"name": "mai", "password": "mai-pass-12345"})
	k := r.ok("POST", "/v1/sync/keys", map[string]any{"name": "portal", "group": "telework", "secrets": false, "meeting": true})
	if k["meeting"] != true {
		t.Fatalf("the key: %v", k)
	}
	key := "Bearer " + k["key"].(string)
	plain := "Bearer " + r.ok("POST", "/v1/sync/keys", map[string]any{"name": "nas", "group": "telework"})["key"].(string)
	r.ok("PATCH", "/v1/groups/telework", map[string]any{"members": []string{"hana", "ken"}})
	if code, out, _ := r.call("POST", "/v1/tokens", "", map[string]any{"name": "ai", "meeting": true}); code != 400 {
		t.Fatalf("meeting on a key that is no sync key: %d %v", code, out)
	}
	listed := false
	for _, x := range r.ok("GET", "/v1/sync/keys", nil)["keys"].([]any) {
		if m := x.(map[string]any); m["name"] == "portal" {
			listed = m["meeting"] == true
		} else if m["meeting"] != nil {
			t.Fatalf("meeting on another key: %v", m)
		}
	}
	if !listed {
		t.Fatal("the key list does not say meeting")
	}
	ask := func(auth string, body map[string]any) (int, map[string]any) {
		c, out, _ := r.call("POST", "/v1/sync/meeting", auth, body)
		return c, out
	}
	want := func(what string, auth string, body map[string]any, status int, code string) {
		t.Helper()
		if c, out := ask(auth, body); c != status || out["code"] != code {
			t.Fatalf("%s: %d %v, want %d %s", what, c, out, status, code)
		}
	}
	hana := map[string]any{"name": "hana"}

	want("a key without meeting", plain, hana, 403, "not_meeting")
	want("the module off", key, hana, 409, "meeting_off")
	r.ok("PUT", "/v1/modules/meeting", map[string]any{"enabled": true})
	want("on, the server not known", key, hana, 409, "meeting_not_set")
	module := func() map[string]any {
		for _, m := range r.ok("GET", "/v1/modules", nil)["modules"].([]any) {
			if m := m.(map[string]any); m["name"] == "meeting" {
				return m
			}
		}
		t.Fatal("no meeting module")
		return nil
	}
	r.s.Real = true // (the modules' state is only looked at on a real system)
	if m := module(); m["kind"] != "way" || m["enabled"] != true || m["up"] != false || m["error"] == nil {
		t.Fatalf("the module before it is set up: %v", m)
	}

	// the settings: checked, and the secret never comes back
	const secretText = "0123456789abcdef0123456789abcdef0123456789abcdef"
	for what, body := range map[string]map[string]any{
		"plain http":            {"url": "http://meet.example.co.jp"},
		"no address":            {"url": "meet"},
		"a query":               {"url": "https://meet.example.co.jp/?a=1"},
		"a short secret":        {"api_secret": "short"},
		"a secret with a space": {"api_secret": "0123456789abcdef 0123456789abcdef0123"},
		"no hours":              {"hours": 0},
		"too many hours":        {"hours": 1000},
	} {
		if code, out, _ := r.call("PUT", "/v1/meeting", "", body); code != 400 {
			t.Fatalf("%s: %d %v", what, code, out)
		}
	}
	set := r.ok("PUT", "/v1/meeting", map[string]any{"url": "https://meet.example.co.jp/", "api_key": "APItest", "api_secret": secretText})
	if set["url"] != "https://meet.example.co.jp" || set["secret_set"] != true || set["ready"] != true || set["hours"] != float64(12) || set["lobby"] != true {
		t.Fatalf("the settings: %v", set)
	}
	for _, out := range []map[string]any{set, r.ok("GET", "/v1/meeting", nil)} {
		for field, v := range out {
			if s, ok := v.(string); ok && strings.Contains(s, secretText) || field == "secret" || field == "api_secret" {
				t.Fatalf("the secret is given back: %v", out)
			}
		}
	}
	if sealed := r.s.State().Meeting.Secret; sealed == "" || strings.Contains(sealed, secretText) {
		t.Fatalf("the secret is not sealed: %q", sealed)
	}
	if m := module(); m["up"] != true || m["error"] != nil {
		t.Fatalf("the module set up: %v", m)
	}
	r.s.Real = false

	// a new service is closed: nobody may start a meeting until a group is chosen
	var service map[string]any
	for _, c := range r.ok("GET", "/v1/consumers", nil)["consumers"].([]any) {
		if c := c.(map[string]any); c["id"] == "meeting" {
			service = c
		}
	}
	if service == nil || service["scope"] != "none" || service["kind"] != "meeting" {
		t.Fatalf("the service: %v", service)
	}
	want("nobody chosen yet", key, hana, 403, "no_meeting")
	r.ok("PUT", "/v1/consumers/meeting", map[string]any{"group": "meeting"})
	r.ok("PATCH", "/v1/groups/meeting", map[string]any{"members": []string{"hana"}})

	// hana starts one
	now := r.s.now().Unix()
	c, m := ask(key, map[string]any{"name": " Hana "})
	if c != 200 || m["role"] != "host" || m["name"] != "hana" || m["display_name"] != "山田 花子" || m["lobby"] != true {
		t.Fatalf("hana's meeting: %d %v", c, m)
	}
	room, token, invite := m["room"].(string), m["token"].(string), m["invite"].(string)
	if exp := int64(m["expires"].(float64)); exp < now+12*3600 || exp > now+12*3600+5 {
		t.Fatalf("expires %d, now %d", exp, now)
	}
	if m["link"] != "https://meet.example.co.jp/#i="+invite || m["open_link"] != "https://meet.example.co.jp/#t="+token+"&i="+invite {
		t.Fatalf("the links: %v", m)
	}
	claims, err := meet.Verify(token, []byte(secretText), now)
	if err != nil || claims["iss"] != "APItest" || claims["sub"] != "u:hana" || claims["name"] != "山田 花子" || claims["metadata"] != `{"role":"host"}` {
		t.Fatalf("the host's token: %v %v", claims, err)
	}
	if v := claims["video"].(map[string]any); v["room"] != room || v["roomAdmin"] != true || v["roomJoin"] != true || v["canPublish"] != true {
		t.Fatalf("the host's rights: %v", v)
	}
	in, err := meet.CheckInvite(invite, "APItest", secretText, now)
	if err != nil || in.Room != room || !in.Lobby || in.Host != "山田 花子" || in.Expires != int64(m["expires"].(float64)) {
		t.Fatalf("the invitation: %+v %v", in, err)
	}
	// every meeting is another room
	if _, again := ask(key, hana); again["room"] == room || again["room"] == nil {
		t.Fatalf("a second meeting: %v", again)
	}

	// ken may not start one, but joins hana's under his own name, without waiting rights of a host
	want("not in the meeting group", key, map[string]any{"name": "ken"}, 403, "no_meeting")
	c, j := ask(key, map[string]any{"name": "ken", "invite": invite})
	if c != 200 || j["role"] != "member" || j["room"] != room || j["invite"] != invite || j["expires"] != m["expires"] || j["display_name"] != "ken" {
		t.Fatalf("ken joins: %d %v", c, j)
	}
	claims, err = meet.Verify(j["token"].(string), []byte(secretText), now)
	if err != nil || claims["sub"] != "u:ken" || claims["metadata"] != `{"role":"member"}` {
		t.Fatalf("ken's token: %v %v", claims, err)
	}
	if v := claims["video"].(map[string]any); v["roomAdmin"] != nil || v["room"] != room || v["canSubscribe"] != true {
		t.Fatalf("ken's rights: %v", v)
	}

	// whom the key does not serve: one answer, with or without an invitation
	for _, name := range []string{"mai", "nobody", "", "HANA!", BindAccount} {
		want("outside the key's group: "+name, key, map[string]any{"name": name}, 403, "not_allowed")
		want("outside the key's group, invited: "+name, key, map[string]any{"name": name, "invite": invite}, 403, "not_allowed")
	}
	// what is no invitation of this server's
	other := meet.MakeInvite("APItest", strings.Repeat("f", 48), meet.Invite{Room: room, Expires: now + 60}, now)
	for what, bad := range map[string]string{"a token": token, "another server's": other, "nonsense": "abc"} {
		want(what, key, map[string]any{"name": "ken", "invite": bad}, 400, "bad_invite")
	}
	old := meet.MakeInvite("APItest", secretText, meet.Invite{Room: room, Expires: now - 1}, now-100)
	want("an old invitation", key, map[string]any{"name": "ken", "invite": old}, 403, "expired")

	// other hours, no waiting room; the secret stays when it is not given again
	set = r.ok("PUT", "/v1/meeting", map[string]any{"hours": 2, "lobby": false})
	if set["hours"] != float64(2) || set["lobby"] != false || set["secret_set"] != true || set["ready"] != true || set["url"] != "https://meet.example.co.jp" {
		t.Fatalf("the settings changed: %v", set)
	}
	c, m = ask(key, hana)
	if exp := int64(m["expires"].(float64)); c != 200 || m["lobby"] != false || exp < now+2*3600 || exp > now+2*3600+5 {
		t.Fatalf("two hours, no waiting room: %d %v", c, m)
	}
	if in, err := meet.CheckInvite(m["invite"].(string), "APItest", secretText, now); err != nil || in.Lobby {
		t.Fatalf("the invitation without a waiting room: %+v %v", in, err)
	}

	// a disabled account, and the module switched off again
	r.ok("PATCH", "/v1/users/hana", map[string]any{"enabled": false})
	want("disabled", key, hana, 401, "disabled")
	r.ok("PATCH", "/v1/users/hana", map[string]any{"enabled": true})
	r.ok("PUT", "/v1/modules/meeting", map[string]any{"enabled": false})
	want("switched off", key, hana, 409, "meeting_off")
	for _, c := range r.ok("GET", "/v1/consumers", nil)["consumers"].([]any) {
		if c.(map[string]any)["id"] == "meeting" {
			t.Fatal("the service is still listed with the module off")
		}
	}

	// a backup's state restored under another master key: the meeting server's key is sealed anew
	k1, k2 := make([]byte, 32), make([]byte, 32)
	k2[0] = 9
	b1, _ := secret.NewBox(k1)
	b2, _ := secret.NewBox(k2)
	st := &State{Meeting: &MeetingConf{URL: "https://meet.example.co.jp", APIKey: "APItest", Secret: b1.Seal(secretText)}}
	if err := reseal(st, b1, b2); err != nil {
		t.Fatal(err)
	}
	if got, err := b2.Open(st.Meeting.Secret); err != nil || got != secretText {
		t.Fatalf("resealed: %q %v", got, err)
	}
	if err := reseal(&State{Meeting: &MeetingConf{URL: "https://meet.example.co.jp"}}, b1, b2); err != nil {
		t.Fatalf("settings without a secret yet: %v", err)
	}
}
