package auth

import (
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"keelauth/internal/authlog"
	"keelauth/internal/module/limit"
)

// The login record and the lockouts (docs/08): every door writes who tried, from where and
// how it ended (internal/authlog); GET /v1/logins asks; GET/DELETE /v1/lockouts shows who
// waits now after too many failures and lets them in again.

// alog is the login record: on the VM's data disk, in memory otherwise (tests).
func (s *Server) alog() *authlog.Log {
	s.alogOnce.Do(func() {
		s.alogV = &authlog.Log{Now: s.now, KeepFn: func() int { return int(s.loginKeepV.Load()) }}
		if s.Real { // tests run on a made-up system: nothing of theirs goes to the real disk
			s.alogV.Dir = filepath.Join(s.Data, "authlog")
		}
	})
	return s.alogV
}

// hostOf: the address without the port.
func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// seenName: a typed name as the record keeps it: only what has the form of a name (people
// type passwords into the name box), lower case.
func seenName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.IndexByte(name, '@'); i > 0 { // alice@domain
		name = name[:i]
	}
	if ValidUserName(name) || strings.HasPrefix(name, "device:") {
		return name
	}
	return ""
}

// clientAddr: the address a gateway says the person came from ("client" in the verify and
// self-service calls): kept only when it is an address, in its plain form.
func clientAddr(v string) string {
	if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
		return ip.String()
	}
	return ""
}

// logLogin writes one entry. why "" = it was let in. from is who called keelAuth; client is
// where the person sat when a gateway asked for them (clientAddr; "" at the other doors).
// client is what the gateway says, for the record only: nothing is counted or locked by it.
func (s *Server) logLogin(entry, name, from, client, via, why string) {
	e := authlog.Event{Name: seenName(name), Entry: entry, From: hostOf(from), Client: client, Via: via, OK: why == "", Why: why}
	if e.OK && (e.Name == BindAccount || strings.HasPrefix(e.Name, "device:")) {
		s.alog().AddQuiet(e) // a device binds all day
		return
	}
	s.alog().Add(e)
}

// moduleAudit is the ldap and oidc modules' Audit.
func (s *Server) moduleAudit(entry string) func(name, addr string, ok bool, why string) {
	return func(name, addr string, ok bool, why string) {
		if ok {
			why = ""
		} else if why == "" {
			why = authlog.Refused
		}
		if why == authlog.Refused && !strings.HasPrefix(name, "device:") {
			why = s.whyRefused(name)
		}
		s.logLogin(entry, name, addr, "", "", why)
	}
}

// whyRefused: a door that only knows "no" (LDAP, the SSO form): say which no when
// the account store can tell.
func (s *Server) whyRefused(name string) string {
	if n := seenName(name); n != "" {
		if u, err := s.Eng.User(n); err != nil {
			return authlog.NoAccount
		} else if !u.Enabled {
			return authlog.Disabled
		}
	}
	return authlog.Refused
}

// ---- GET /v1/logins ----

func (s *Server) getLogins(r *http.Request) (any, error) {
	v := r.URL.Query()
	q := authlog.Query{Entry: v.Get("entry")}
	if n := strings.ToLower(strings.TrimSpace(v.Get("name"))); n != "" {
		q.Name = n
	} else if n := strings.ToLower(strings.TrimSpace(v.Get("q"))); n != "" {
		q.Name, q.Like = n, true
	}
	switch v.Get("ok") {
	case "":
	case "true", "false":
		ok := v.Get("ok") == "true"
		q.OK = &ok
	default:
		return nil, coded(http.StatusBadRequest, "", "ok: true or false")
	}
	if b := v.Get("before"); b != "" {
		t, err := time.Parse(time.RFC3339Nano, b)
		if err != nil {
			return nil, coded(http.StatusBadRequest, "", "before: a time as the entries have it")
		}
		q.Before = t
	}
	if l := v.Get("limit"); l != "" {
		for _, c := range l {
			if c < '0' || c > '9' || q.Limit > 1000 {
				return nil, coded(http.StatusBadRequest, "", "limit: a number")
			}
			q.Limit = q.Limit*10 + int(c-'0')
		}
	}
	es, more := s.alog().Find(q)
	return map[string]any{"logins": es, "more": more, "keep_days": s.alog().KeepDays()}, nil
}

// ---- lockouts ----

// Lockout is somebody who waits now. Kind: "account" (a name), "address" (where the tries
// came from), "client" (an SSO application's secret). Entry: whose counter it is: "web" =
// the page, verify and self-service together; "ldap"; "oidc".
type Lockout struct {
	Kind    string    `json:"kind"`
	Key     string    `json:"key"`
	Entry   string    `json:"entry"`
	Until   time.Time `json:"until"`
	Seconds int       `json:"seconds"`
}

func lockKind(key string) (kind, shown string) {
	switch {
	case strings.HasPrefix(key, "client:"):
		return "client", strings.TrimPrefix(key, "client:")
	case net.ParseIP(key) != nil:
		return "address", key
	}
	return "account", key
}

func (s *Server) lockouts() []Lockout {
	now := s.now()
	out := []Lockout{}
	add := func(entry string, es []limit.Entry) {
		for _, e := range es {
			if e.Key == "#unlock" {
				continue
			}
			kind, key := lockKind(e.Key)
			out = append(out, Lockout{Kind: kind, Key: key, Entry: entry, Until: e.Until.UTC(), Seconds: int(e.Until.Sub(now).Seconds()) + 1})
		}
	}
	add(authlog.Web, s.sessions.locks(now))
	s.hmu.Lock()
	o, l := s.oidcSrv, s.ldapSrv
	s.hmu.Unlock()
	if l != nil {
		add(authlog.LDAP, l.Locks())
	}
	if o != nil {
		add(authlog.OIDC, o.Locks())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Entry < out[j].Entry
	})
	return out
}

// lockView: who waits now, for the user list: the accounts by name, and the addresses by
// door (an LDAP or SSO address that waits stops everybody who comes from it).
type lockView struct {
	names map[string]int // seconds
	addrs map[string]int // door + " " + address
}

func (s *Server) lockView() lockView {
	v := lockView{map[string]int{}, map[string]int{}}
	for _, l := range s.lockouts() {
		switch l.Kind {
		case "account":
			v.names[l.Key] = max(v.names[l.Key], l.Seconds)
		case "address":
			v.addrs[l.Entry+" "+l.Key] = l.Seconds
		}
	}
	return v
}

// of: how long the account waits: by its name, or because its last try failed from an
// address that still waits (five failures from one desk lock the desk's address before the
// name: the person is stopped all the same and has to show as locked).
func (v lockView) of(name string, la authlog.Last) int {
	n := v.names[name]
	if f := la.Fail; f != nil && (la.OK == nil || la.OK.Time.Before(f.Time)) {
		n = max(n, v.addrs[f.Entry+" "+f.From])
	}
	return n
}

func (s *Server) getLockouts(r *http.Request) (any, error) {
	return map[string]any{"lockouts": s.lockouts()}, nil
}

// DELETE /v1/lockouts?key=<account, address or client>[&entry=web|ldap|oidc]: lets it in
// again at once, at every door or at one.
func (s *Server) deleteLockout(r *http.Request) (any, error) {
	key, entry := strings.TrimSpace(r.URL.Query().Get("key")), r.URL.Query().Get("entry")
	if key == "" || key == "#unlock" {
		return nil, coded(http.StatusBadRequest, "", "key: the account, address or client to let in again")
	}
	// an account's failures also count against the addresses they came from (ldap, oidc): to
	// let the person in again those go too, or the next try from the same desk still waits
	keys := []string{key, strings.ToLower(key)}
	if kind, _ := lockKind(key); kind == "account" {
		no := false
		recent, _ := s.alog().Find(authlog.Query{Name: strings.ToLower(key), OK: &no, Limit: 50})
		for _, e := range recent {
			if e.From != "" && s.now().Sub(e.Time) < limit.Max && !slices.Contains(keys, e.From) {
				keys = append(keys, e.From)
			}
		}
	}
	n := 0
	if entry == "" || entry == authlog.Web {
		if s.sessions.unlock(strings.ToLower(key)) {
			n++
		}
	}
	s.hmu.Lock()
	o, l := s.oidcSrv, s.ldapSrv
	s.hmu.Unlock()
	for _, k := range keys {
		if l != nil && (entry == "" || entry == authlog.LDAP) && l.Unlock(k) {
			n++
		}
		if o != nil && (entry == "" || entry == authlog.OIDC) && (o.Unlock(k) || o.Unlock("client:"+k)) {
			n++
		}
	}
	if n == 0 {
		return nil, coded(http.StatusNotFound, "not_locked", "%s is not waiting", key)
	}
	s.Log.Printf("lockout of %s lifted by %s", key, caller(r).Name)
	return map[string]any{"ok": true}, nil
}
