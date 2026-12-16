package auth

import (
	"keelauth/internal/authlog"
	"net/http"
	"strings"
)

// POST /v1/sync/verify (docs/02 section 9): a service that lets people in by itself, and has
// no web page of keelAuth's to send them to, asks here whether a name, a password and the
// authenticator app's code are right: a gateway that people log in to from outside the
// office. It calls with its sync key; the answer says yes only for an account its group
// lets in. The service never holds a password: it hands on what was typed, once.
//
// LDAP cannot do this: a bind has no place for the second factor, and a gateway reachable
// from the Internet should not be let in on a password alone. A key made with require_totp
// passes nobody without an authenticator app (the module off: nobody at all).
//
// What is told apart, for the service to say something useful to its user: a wrong name or
// password (bad_login, the two never told apart), the code missing (totp_required) or wrong
// (bad_code), no authenticator app though the key wants one (totp_not_set), an account that
// is right and not in the service's group (not_allowed) or disabled (disabled): the last
// three only after the password was right, so a stranger learns nothing from them. Wrong
// tries count as the page's do (five, then a wait that doubles), on the same counter.

type verifyOut struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"display_name"`
	Groups      []string `json:"groups"`
	// TOTP: a code was asked and was right.
	TOTP bool `json:"totp"`
	// TOTPSetAt: as in the sync (when the authenticator was set up, "" without one).
	TOTPSetAt string `json:"totp_set_at"`
	// Features: the feature modules the sync key reads (features.go).
	Features map[string]any `json:"features,omitempty"`
	// MustChange: the administrator wants the password changed at the next login; the
	// service decides whether it lets such an account in.
	MustChange bool   `json:"must_change"`
	SetAt      string `json:"password_set_at"`
}

func (s *Server) postSyncVerify(r *http.Request) (any, error) {
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
		// Client: the address the person came from, as the service saw it. Optional; kept in
		// the login record beside the service's own address, and used for nothing else.
		Client string `json:"client"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := caller(r)
	who := "keel"
	key := s.syncKeyOf(c)
	if key != nil {
		who = "sync key " + key.Name
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	now := s.now()
	badLogin := coded(http.StatusUnauthorized, "bad_login", "wrong user name or password")
	if !ValidUserName(name) || name == BindAccount || req.Password == "" {
		return nil, badLogin
	}
	via := "keel"
	if key != nil {
		via = key.Name
	}
	rec := func(why string) { s.logLogin(authlog.Verify, name, r.RemoteAddr, clientAddr(req.Client), via, why) }
	if s.sessions.blocked(name, now) {
		rec(authlog.Locked)
		return nil, coded(http.StatusTooManyRequests, "too_many", "too many failed logins: wait a few minutes")
	}
	u, err := s.Eng.User(name)
	if err != nil {
		s.sessions.fail(name, now)
		rec(authlog.NoAccount)
		return nil, badLogin
	}
	ok, err := s.Eng.CheckPassword(name, req.Password)
	if err != nil {
		return nil, err
	}
	if !ok {
		s.sessions.fail(name, now)
		s.Log.Printf("verify %s for %s: wrong password", name, who)
		rec(authlog.BadPassword)
		return nil, badLogin
	}
	if !u.Enabled {
		rec(authlog.Disabled)
		return nil, coded(http.StatusUnauthorized, "disabled", "this account is disabled")
	}
	if consumer := consumerOfSync(c); c.Kind == "sync" && !s.allowed(name, consumer) {
		s.Log.Printf("verify %s for %s: not in its group", name, who)
		rec(authlog.NotAllowed)
		return nil, coded(http.StatusForbidden, "not_allowed", "this account may not use this service")
	}
	asked := s.totpNeeded(name)
	self := key != nil && key.SelfService // its front end can send the person to finish setting up (selfservice.go)
	if !asked && key != nil && key.RequireTOTP && !self {
		s.Log.Printf("verify %s for %s: no authenticator app", name, who)
		rec(authlog.NoTOTP)
		return nil, coded(http.StatusForbidden, "totp_not_set", "set up an authenticator app on keelAuth's page first")
	}
	if asked {
		if strings.TrimSpace(req.Code) == "" {
			return nil, coded(http.StatusUnauthorized, "totp_required", "enter the code from your authenticator app")
		}
		if !s.totpCheck(name, req.Code) {
			s.sessions.fail(name, now)
			s.Log.Printf("verify %s for %s: wrong code", name, who)
			rec(authlog.BadCode)
			return nil, coded(http.StatusUnauthorized, "bad_code", "the code is wrong")
		}
	}
	if s.initialExpired(name) {
		s.Log.Printf("verify %s for %s: initial password expired", name, who)
		rec(authlog.Expired)
		return nil, coded(http.StatusForbidden, "password_expired", "this initial password has expired: ask the administrator for a new one")
	}
	if self && len(s.selfNeeds(name, key)) > 0 {
		s.Log.Printf("verify %s for %s: setting up not finished (%s)", name, who, strings.Join(s.selfNeeds(name, key), ", "))
		return nil, s.setupNeeded(name, key)
	}
	s.sessions.ok(name)
	s.Log.Printf("verify %s for %s: ok", name, who)
	rec("")
	out := verifyOut{Name: u.Name, DisplayName: u.DisplayName, Groups: s.nestedGroupsOf(u.Name, u.Groups), TOTP: asked, TOTPSetAt: s.totpSetAt(u.Name)}
	if out.Groups == nil {
		out.Groups = []string{}
	}
	if key != nil && len(key.Features) > 0 {
		out.Features = s.featureValues(u.Name, key.Features)
	}
	if d := s.State().Users[name]; d != nil {
		out.MustChange, out.SetAt = d.MustChange, d.SetAt
	}
	return out, nil
}

// POST /v1/sync/verify/code (docs/02 section 9.7): the authenticator's code alone, no
// password. For a gateway that already knows who is asking by something else it holds and
// wants the second factor on top: a phone paired by a ticket that one of the person's own
// enrolled computers asked for. Only a key that passes nobody without an authenticator and
// acts for the people themselves (require_totp and self_service: the gateway's) may ask; a
// code is six digits, so wrong ones count on the same counter as wrong passwords (five,
// then a wait), and the gateway asks only after its own proof held.
func (s *Server) postSyncVerifyCode(r *http.Request) (any, error) {
	var req struct {
		Name   string `json:"name"`
		Code   string `json:"code"`
		Client string `json:"client"` // as in verify
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := caller(r)
	key := s.syncKeyOf(c)
	if key == nil || !key.RequireTOTP || !key.SelfService {
		return nil, coded(http.StatusForbidden, "not_self_service", "only a sync key with require_totp and self_service may check a code alone")
	}
	name := strings.ToLower(strings.TrimSpace(req.Name))
	now := s.now()
	badCode := coded(http.StatusUnauthorized, "bad_code", "the code is wrong")
	if !ValidUserName(name) || name == BindAccount || strings.TrimSpace(req.Code) == "" {
		return nil, badCode
	}
	rec := func(why string) {
		s.logLogin(authlog.Verify, name, r.RemoteAddr, clientAddr(req.Client), key.Name, why)
	}
	if s.sessions.blocked(name, now) {
		rec(authlog.Locked)
		return nil, coded(http.StatusTooManyRequests, "too_many", "too many failed logins: wait a few minutes")
	}
	u, err := s.Eng.User(name)
	if err != nil {
		s.sessions.fail(name, now)
		rec(authlog.NoAccount)
		return nil, badCode
	}
	if !u.Enabled {
		rec(authlog.Disabled)
		return nil, coded(http.StatusUnauthorized, "disabled", "this account is disabled")
	}
	if !s.allowed(name, consumerOfSync(c)) {
		rec(authlog.NotAllowed)
		return nil, coded(http.StatusForbidden, "not_allowed", "this account may not use this service")
	}
	if !s.totpNeeded(name) {
		rec(authlog.NoTOTP)
		return nil, coded(http.StatusForbidden, "totp_not_set", "no authenticator app is set up")
	}
	if !s.totpCheck(name, req.Code) {
		s.sessions.fail(name, now)
		s.Log.Printf("verify code %s for sync key %s: wrong code", name, key.Name)
		rec(authlog.BadCode)
		return nil, badCode
	}
	if len(s.selfNeeds(name, key)) > 0 {
		return nil, s.setupNeeded(name, key)
	}
	s.sessions.ok(name)
	s.Log.Printf("verify code %s for sync key %s: ok", name, key.Name)
	rec("")
	out := verifyOut{Name: u.Name, DisplayName: u.DisplayName, Groups: s.nestedGroupsOf(u.Name, u.Groups), TOTP: true, TOTPSetAt: s.totpSetAt(u.Name)}
	if out.Groups == nil {
		out.Groups = []string{}
	}
	if len(key.Features) > 0 {
		out.Features = s.featureValues(u.Name, key.Features)
	}
	if d := s.State().Users[name]; d != nil {
		out.MustChange, out.SetAt = d.MustChange, d.SetAt
	}
	return out, nil
}
