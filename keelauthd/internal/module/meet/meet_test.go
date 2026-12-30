package meet

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"testing"
)

type vectors struct {
	APIKey    string `json:"api_key"`
	APISecret string `json:"api_secret"`
	Room      string `json:"room"`
	Now       int64  `json:"now"`
	Expires   int64  `json:"expires"`
	InviteKey string `json:"invite_key_hex"`
	Invite    struct {
		Lobby bool   `json:"lobby"`
		Host  string `json:"host"`
		Value string `json:"value"`
	} `json:"invite"`
	Host, Member, Guest struct {
		Identity, Name, Value string
	}
}

// The vectors are keelMeet's (tests/vectors.json there, made by its join/tokens.py): what
// the meeting server makes of the same inputs, byte for byte.
func load(t *testing.T) vectors {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &v) != nil || json.Unmarshal(b, &raw) != nil {
		t.Fatal("testdata/vectors.json does not read")
	}
	for k, p := range map[string]any{"host_token": &v.Host, "member_token": &v.Member, "waiting_guest_token": &v.Guest} {
		if err := json.Unmarshal(raw[k], p); err != nil {
			t.Fatal(k, err)
		}
	}
	return v
}

func TestVectors(t *testing.T) {
	v := load(t)
	if got := hex.EncodeToString(InviteKey(v.APISecret)); got != v.InviteKey {
		t.Fatalf("the invitation's key: %s", got)
	}
	in := Invite{Room: v.Room, Expires: v.Expires, Lobby: v.Invite.Lobby, Host: v.Invite.Host}
	if got := MakeInvite(v.APIKey, v.APISecret, in, v.Now); got != v.Invite.Value {
		t.Fatalf("the invitation:\n got %s\nwant %s", got, v.Invite.Value)
	}
	if got := AccessToken(v.APIKey, v.APISecret, "yamada", v.Host.Name, v.Room, RoleHost, v.Expires, v.Now); got != v.Host.Value {
		t.Fatalf("the host's token:\n got %s\nwant %s", got, v.Host.Value)
	}
	if got := AccessToken(v.APIKey, v.APISecret, "suzuki", v.Member.Name, v.Room, RoleMember, v.Expires, v.Now); got != v.Member.Value {
		t.Fatalf("a member's token:\n got %s\nwant %s", got, v.Member.Value)
	}
	// what the meeting server signed is read here too
	claims, err := Verify(v.Guest.Value, []byte(v.APISecret), v.Now+1)
	if err != nil || claims["sub"] != v.Guest.Identity {
		t.Fatalf("a guest's token: %v %v", claims, err)
	}
}

func TestInvite(t *testing.T) {
	v := load(t)
	got, err := CheckInvite(v.Invite.Value, v.APIKey, v.APISecret, v.Now+1)
	if err != nil || got != (Invite{Room: v.Room, Expires: v.Expires, Lobby: true, Host: "Yamada Taro"}) {
		t.Fatalf("%+v %v", got, err)
	}
	flip := v.Invite.Value[:len(v.Invite.Value)-1] + "A"
	if flip == v.Invite.Value {
		flip = v.Invite.Value[:len(v.Invite.Value)-1] + "B"
	}
	wrongKey := Sign(map[string]any{"iss": v.APIKey, "keelmeet": "invite", "room": v.Room, "nbf": v.Now, "exp": v.Expires}, []byte(v.APISecret))
	otherServer := MakeInvite("APIother", v.APISecret, Invite{Room: v.Room, Expires: v.Expires}, v.Now)
	none := b64.EncodeToString(compact(map[string]any{"alg": "none"})) + "." +
		b64.EncodeToString(compact(map[string]any{"iss": v.APIKey, "keelmeet": "invite", "room": v.Room, "exp": v.Expires})) + "."
	for _, c := range []struct {
		what, note string
		now        int64
		want       error
	}{
		{"its time has passed", v.Invite.Value, v.Expires, ErrExpired},
		{"a clock far behind", v.Invite.Value, v.Now - 61, ErrNotYet},
		{"a changed signature", flip, v.Now + 1, ErrSignature},
		{"a token is no invitation", v.Host.Value, v.Now + 1, ErrSignature},
		{"signed with the token's key", wrongKey, v.Now + 1, ErrSignature},
		{"another server's", otherServer, v.Now + 1, ErrMalformed},
		{"alg none", none, v.Now + 1, ErrMalformed},
		{"empty", "", v.Now + 1, ErrMalformed},
		{"two parts", "a.b", v.Now + 1, ErrMalformed},
	} {
		if _, err := CheckInvite(c.note, v.APIKey, v.APISecret, c.now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.what, err, c.want)
		}
	}
	// an invitation is no token: LiveKit's key does not check it
	if _, err := Verify(v.Invite.Value, []byte(v.APISecret), v.Now+1); !errors.Is(err, ErrSignature) {
		t.Errorf("an invitation as a token: %v", err)
	}
}

func TestNamesOutsideASCII(t *testing.T) {
	v := load(t)
	// a name with what Go's JSON writer escapes by default: written as it is, and read back
	tok := AccessToken(v.APIKey, v.APISecret, "sato", "佐藤 <花子> & Co", v.Room, RoleMember, v.Expires, v.Now)
	claims, err := Verify(tok, []byte(v.APISecret), v.Now+1)
	if err != nil || claims["name"] != "佐藤 <花子> & Co" {
		t.Fatalf("%v %v", claims, err)
	}
	raw, _ := b64.DecodeString(tok[len(header)+1 : len(tok)-44])
	if !regexp.MustCompile(`"name":"佐藤 <花子> & Co"`).Match(raw) {
		t.Fatalf("escaped: %s", raw)
	}
}

func TestRooms(t *testing.T) {
	seen := map[string]bool{}
	ok := regexp.MustCompile(`^m-[a-hj-km-np-z2-9]{20}$`)
	for range 200 {
		r := NewRoom()
		if seen[r] || !ok.MatchString(r) {
			t.Fatalf("room %q", r)
		}
		seen[r] = true
	}
}
