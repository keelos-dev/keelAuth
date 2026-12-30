// Package meet signs the two notes of a keelMeet meeting: LiveKit's access token and the
// invitation (keelMeet docs/tokens.md, which is the contract: change it there first). The
// meeting server holds the same key pair and checks them; keelAuth never talks to it.
//
// Both are JWTs with HS256. A token is signed with the key pair's secret as it is; an
// invitation with a key made from it (InviteKey), so one is never taken for the other.
package meet

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

const (
	inviteLabel = "keelmeet-invite-v1"

	RoleHost   = "host"   // started the meeting: lets guests in, puts people out
	RoleMember = "member" // has an account here: no waiting
)

// roomAlphabet: no 0/o and no 1/l/i (31 characters: 20 of them are about 99 bits).
const roomAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

var (
	ErrMalformed = errors.New("malformed")
	ErrSignature = errors.New("bad_signature")
	ErrExpired   = errors.New("expired")
	ErrNotYet    = errors.New("not_yet")
)

var b64 = base64.RawURLEncoding

// compact is JSON as both sides write it: keys sorted, no spaces, nothing escaped that
// need not be.
func compact(v map[string]any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err) // maps of strings, numbers and booleans
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

var header = b64.EncodeToString(compact(map[string]any{"alg": "HS256", "typ": "JWT"}))

func mac(key []byte, body string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(body))
	return h.Sum(nil)
}

// Sign makes the note of the claims.
func Sign(claims map[string]any, key []byte) string {
	body := header + "." + b64.EncodeToString(compact(claims))
	return body + "." + b64.EncodeToString(mac(key, body))
}

// Verify gives the claims of a note signed with key whose time has come and not passed.
func Verify(note string, key []byte, now int64) (map[string]any, error) {
	parts := strings.Split(note, ".")
	if len(parts) != 3 || len(note) > 4096 {
		return nil, ErrMalformed
	}
	var head struct {
		Alg string `json:"alg"`
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hb, &head) != nil || head.Alg != "HS256" {
		return nil, ErrMalformed
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, ErrMalformed
	}
	if !hmac.Equal(sig, mac(key, parts[0]+"."+parts[1])) {
		return nil, ErrSignature
	}
	cb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	var claims map[string]any
	if json.Unmarshal(cb, &claims) != nil || claims == nil {
		return nil, ErrMalformed
	}
	exp, ok := claims["exp"].(float64)
	if !ok {
		return nil, ErrMalformed
	}
	nbf, ok := claims["nbf"].(float64)
	if _, there := claims["nbf"]; there && !ok {
		return nil, ErrMalformed
	}
	if float64(now) >= exp {
		return nil, ErrExpired
	}
	if float64(now) < nbf-60 {
		return nil, ErrNotYet
	}
	return claims, nil
}

// InviteKey is the key invitations are signed with.
func InviteKey(apiSecret string) []byte {
	return mac([]byte(apiSecret), inviteLabel)
}

// NewRoom makes up a room's name: "m-" and 20 characters nobody guesses.
func NewRoom() string {
	out := []byte("m-")
	buf := make([]byte, 1)
	for len(out) < 22 {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		// 248 = 8 × 31: the bytes below it are spread evenly over the alphabet
		if buf[0] < 248 {
			out = append(out, roomAlphabet[int(buf[0])%len(roomAlphabet)])
		}
	}
	return string(out)
}

// Invite is what an invitation says.
type Invite struct {
	Room    string
	Expires int64
	Lobby   bool   // guests wait until the host lets them in
	Host    string // the host's name, shown to a guest who is asked for theirs
}

// MakeInvite signs "a guest of this room, until then".
func MakeInvite(apiKey, apiSecret string, in Invite, now int64) string {
	return Sign(map[string]any{"iss": apiKey, "keelmeet": "invite", "room": in.Room, "nbf": now, "exp": in.Expires,
		"lobby": in.Lobby, "host": in.Host}, InviteKey(apiSecret))
}

// CheckInvite reads an invitation of this key pair's.
func CheckInvite(invite, apiKey, apiSecret string, now int64) (Invite, error) {
	claims, err := Verify(invite, InviteKey(apiSecret), now)
	if err != nil {
		return Invite{}, err
	}
	room, _ := claims["room"].(string)
	if claims["keelmeet"] != "invite" || claims["iss"] != apiKey || room == "" {
		return Invite{}, ErrMalformed
	}
	exp, _ := claims["exp"].(float64)
	lobby, _ := claims["lobby"].(bool)
	host, _ := claims["host"].(string)
	return Invite{Room: room, Expires: int64(exp), Lobby: lobby, Host: host}, nil
}

// AccessToken signs LiveKit's token for one account in one room: role is RoleHost or
// RoleMember (a guest's is the meeting server's to sign).
func AccessToken(apiKey, apiSecret, account, name, room, role string, expires, now int64) string {
	video := map[string]any{"room": room, "roomJoin": true, "canPublish": true, "canSubscribe": true, "canPublishData": true}
	if role == RoleHost {
		video["roomAdmin"] = true
	}
	identity := "u:" + account
	return Sign(map[string]any{"iss": apiKey, "sub": identity, "jti": identity, "name": name, "nbf": now, "exp": expires,
		"video": video, "metadata": string(compact(map[string]any{"role": role}))}, []byte(apiSecret))
}
