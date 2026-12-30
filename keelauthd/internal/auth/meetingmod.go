package auth

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"keelauth/internal/module/meet"
)

// The meeting module (docs/02 §9.9; keelMeet docs/design.md): keelAuth says who may start a
// keelMeet meeting and signs the two notes of one: the host's token and the invitation its
// guests come in with (internal/module/meet; the contract is keelMeet's docs/tokens.md).
//
// Nothing of its own listens and nothing is asked of the meeting server: the module holds
// the key pair that server's LiveKit holds, and the server believes what is signed with it.
// So the meeting server, which stands outside for guests' browsers, never reaches in here.
//
// Who may start one goes by group as every service does (access.go, "meeting"): closed
// until the administrator chooses. Joining a meeting somebody else started needs no
// service: a guest without any account can do that.
//
// People do not ask here themselves. A front end that already knows who is asking (the
// gateway, by the key of the person's enrolled computer) asks in their name with a sync key
// that was made with meeting; the person must be one its group serves.

// MeetingConf is the module's settings.
type MeetingConf struct {
	// URL: the meeting page's address (https://meet.example.co.jp), what links are made of.
	URL string `json:"url"`
	// APIKey / Secret: the key pair of the meeting server's LiveKit; Secret is sealed.
	APIKey string `json:"api_key"`
	Secret string `json:"secret"`
	// Hours: how long a meeting's invitation holds (0 = meetingHours).
	Hours int `json:"hours,omitempty"`
	// NoLobby: guests come straight in; else they wait until the host lets them in.
	NoLobby bool `json:"no_lobby,omitempty"`
}

const (
	meetingHours    = 12
	meetingMaxHours = 168
)

var errMeetingNotSet = errors.New("the meeting server's address and key are not set")

// meetingConf: the settings and the opened secret; ok = complete.
func (s *Server) meetingConf() (MeetingConf, string, bool) {
	c := s.State().Meeting
	if c == nil || c.URL == "" || c.APIKey == "" || c.Secret == "" {
		return MeetingConf{}, "", false
	}
	sec, err := s.box.Open(c.Secret)
	if err != nil || sec == "" {
		return MeetingConf{}, "", false
	}
	out := *c
	if out.Hours <= 0 {
		out.Hours = meetingHours
	}
	return out, sec, true
}

func (s *Server) meetingOut() map[string]any {
	c := s.State().Meeting
	if c == nil {
		c = &MeetingConf{}
	}
	hours := c.Hours
	if hours <= 0 {
		hours = meetingHours
	}
	_, _, ready := s.meetingConf()
	// the secret is never given back: only whether there is one
	return map[string]any{"url": c.URL, "api_key": c.APIKey, "secret_set": c.Secret != "", "hours": hours,
		"lobby": !c.NoLobby, "ready": ready}
}

func (s *Server) getMeeting(r *http.Request) (any, error) { return s.meetingOut(), nil }

// meetingURL checks the page's address: https, a host, nothing after it but a path. Plain
// http only for this machine itself (a test).
func meetingURL(v string) (string, error) {
	v = strings.TrimRight(strings.TrimSpace(v), "/")
	u, err := url.Parse(v)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(v) > 200 {
		return "", bad("url: the meeting page's address, like https://meet.example.co.jp")
	}
	host := u.Hostname()
	local := host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return "", bad("url: the meeting page's address must begin with https://")
	}
	return v, nil
}

func plainWord(v string, min, max int) bool {
	if len(v) < min || len(v) > max {
		return false
	}
	for _, c := range v {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

// putMeeting sets what is given: {"url", "api_key", "api_secret", "hours", "lobby"}. The
// secret is write-only; left out, the one there stays.
func (s *Server) putMeeting(r *http.Request) (any, error) {
	var req struct {
		URL       *string `json:"url"`
		APIKey    *string `json:"api_key"`
		APISecret *string `json:"api_secret"`
		Hours     *int    `json:"hours"`
		Lobby     *bool   `json:"lobby"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	var addr string
	if req.URL != nil && strings.TrimSpace(*req.URL) != "" {
		var err error
		if addr, err = meetingURL(*req.URL); err != nil {
			return nil, err
		}
	}
	if req.APIKey != nil {
		*req.APIKey = strings.TrimSpace(*req.APIKey)
		if *req.APIKey != "" && !plainWord(*req.APIKey, 1, 64) {
			return nil, bad("api_key: the name of the meeting server's key pair (at most 64 characters, no spaces)")
		}
	}
	if req.APISecret != nil {
		*req.APISecret = strings.TrimSpace(*req.APISecret)
		if !plainWord(*req.APISecret, 32, 128) {
			return nil, bad("api_secret: the secret of the meeting server's key pair (32 to 128 characters, no spaces)")
		}
	}
	if req.Hours != nil && (*req.Hours < 1 || *req.Hours > meetingMaxHours) {
		return nil, bad("hours: 1 to %d", meetingMaxHours)
	}
	err := s.update(func(st *State) error {
		c := st.Meeting
		if c == nil {
			c = &MeetingConf{}
		}
		if req.URL != nil {
			c.URL = addr
		}
		if req.APIKey != nil {
			c.APIKey = *req.APIKey
		}
		if req.APISecret != nil {
			c.Secret = s.box.Seal(*req.APISecret)
		}
		if req.Hours != nil {
			c.Hours = *req.Hours
		}
		if req.Lobby != nil {
			c.NoLobby = !*req.Lobby
		}
		st.Meeting = c
		return nil
	}, false)
	if err != nil {
		return nil, err
	}
	s.Log.Printf("meeting: settings changed (address %q, key %q)", s.State().Meeting.URL, s.State().Meeting.APIKey)
	return s.meetingOut(), nil
}

// MeetingOut is the answer to POST /v1/sync/meeting (keelMeet docs/tokens.md "What the
// module answers").
type MeetingOut struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"` // host: started it; member: joined somebody's
	Room        string `json:"room"`
	Token       string `json:"token"`
	Invite      string `json:"invite"`
	Expires     int64  `json:"expires"`
	Lobby       bool   `json:"lobby"`
	// Link: what guests are sent. OpenLink: what the person's own program opens. Both carry
	// their notes after '#', which no browser sends to a server.
	Link     string `json:"link"`
	OpenLink string `json:"open_link"`
}

// postSyncMeeting: {"name"} starts a meeting in that person's name; {"name", "invite"} lets
// the person into the meeting the invitation is for, under their own name and without
// waiting. The caller is a sync key made with meeting, and vouches for who is asking.
func (s *Server) postSyncMeeting(r *http.Request) (any, error) {
	var req struct {
		Name   string `json:"name"`
		Invite string `json:"invite"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	c := caller(r)
	key := s.syncKeyOf(c)
	if key == nil || !key.Meeting {
		return nil, coded(http.StatusForbidden, "not_meeting", "this key was not made for meetings")
	}
	if !s.moduleOn("meeting") {
		return nil, coded(http.StatusConflict, "meeting_off", "the meeting module is switched off")
	}
	conf, sec, ok := s.meetingConf()
	if !ok {
		return nil, coded(http.StatusConflict, "meeting_not_set", "%v", errMeetingNotSet)
	}
	// nobody typed a password here, so nothing is told apart for a name the key does not
	// serve: no such account, and an account outside the key's group, are one answer
	notAllowed := coded(http.StatusForbidden, "not_allowed", "this account may not use this service")
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if !ValidUserName(name) || name == BindAccount {
		return nil, notAllowed
	}
	u, err := s.Eng.User(name)
	if err != nil || !s.allowed(name, consumerOfSync(c)) {
		return nil, notAllowed
	}
	if !u.Enabled {
		return nil, coded(http.StatusUnauthorized, "disabled", "this account is disabled")
	}
	shown := strings.TrimSpace(u.DisplayName)
	if shown == "" {
		shown = u.Name
	}
	now := s.now().Unix()
	out := MeetingOut{Name: u.Name, DisplayName: shown}
	if req.Invite != "" {
		in, err := meet.CheckInvite(req.Invite, conf.APIKey, sec, now)
		switch {
		case errors.Is(err, meet.ErrExpired):
			return nil, coded(http.StatusForbidden, "expired", "this invitation is past its time")
		case err != nil:
			return nil, coded(http.StatusBadRequest, "bad_invite", "this is not an invitation of this meeting server's")
		}
		out.Role, out.Room, out.Invite, out.Expires, out.Lobby = meet.RoleMember, in.Room, req.Invite, in.Expires, in.Lobby
	} else {
		if !s.allowed(name, AccessMeeting) {
			s.Log.Printf("meeting: %s may not start one (sync key %s)", name, key.Name)
			return nil, coded(http.StatusForbidden, "no_meeting", "this account may not start meetings")
		}
		out.Role, out.Room, out.Expires, out.Lobby = meet.RoleHost, meet.NewRoom(), now+int64(conf.Hours)*3600, !conf.NoLobby
		out.Invite = meet.MakeInvite(conf.APIKey, sec, meet.Invite{Room: out.Room, Expires: out.Expires, Lobby: out.Lobby, Host: shown}, now)
	}
	out.Token = meet.AccessToken(conf.APIKey, sec, u.Name, shown, out.Room, out.Role, out.Expires, now)
	out.Link = conf.URL + "/#i=" + out.Invite
	out.OpenLink = conf.URL + "/#t=" + out.Token + "&i=" + out.Invite
	if out.Role == meet.RoleHost {
		s.Log.Printf("meeting: %s started one (sync key %s)", name, key.Name)
	} else {
		s.Log.Printf("meeting: %s joins one (sync key %s)", name, key.Name)
	}
	return out, nil
}
