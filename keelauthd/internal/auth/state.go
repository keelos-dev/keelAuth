// Package auth is keelauthd itself: its data (state.json), bringing up Kanidm and FreeRADIUS,
// the API, the web page's sessions and MCP. docs/02-keelauthd.md is the specification. All
// system access goes through sys.Sys, all account access through engine.Engine.
package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"keelauth/internal/module/phone"
	"maps"
	"path/filepath"
	"regexp"
	"slices"

	"keelauth/internal/sys"
)

const (
	DataDir        = "/data/keelauth"
	Socket         = "/var/run/keelauthd.sock"
	AdminGroup     = "keelauth-admins"
	BindAccount    = "keelauth-ldap" // the read-only LDAP bind account for devices
	DefaultDomain  = "keelauth.internal"
	DefaultHTTPS   = ":443"
	DefaultHTTP    = ":80" // redirects to DefaultHTTPS (server.go)
	DefaultLDAP    = 636
	KanidmPort     = 8443
	RadiusPort     = 1812
	DefaultKeep    = 14
	statePerm      = 0o600
	stateFile      = "state.json"
	masterKeyFile  = "master.key"
	stateVersion   = 1
	tokenPrefix    = "kat_" // MCP tokens
	syncKeyPrefix  = "kas_" // keelNAS sync keys
	apiKeyPrefix   = "kap_" // API keys of other systems (tokens.go)
	sealedAdminKey = "idm_admin"
)

// UserData is what keelauthd keeps of a user beside the engine: the NT hash (sealed),
// when the password was set, "must change".
type UserData struct {
	NT         string `json:"nt,omitempty"` // sealed NT hash
	SetAt      string `json:"password_set_at,omitempty"`
	MustChange bool   `json:"must_change,omitempty"`
	// MailDomains: the mail domains ticked for the account (maildomains.go): a mailbox
	// <name>@<domain> at each, where the mail server has no group of its own (access.go).
	MailDomains []string `json:"mail_domains,omitempty"`
	// TOTP: the sealed secret of the user's second-factor code (totpmod.go); "" = none.
	TOTP      string `json:"totp,omitempty"`
	TOTPSetAt string `json:"totp_set_at,omitempty"`
	// Features: the values of the feature modules (features.go), by module name.
	Features map[string]json.RawMessage `json:"features,omitempty"`
}

// GroupData is what keelauthd keeps of a group beside the engine: nothing now (what a group
// gives its members is State.ServiceGroups, access.go).
type GroupData struct{}

// RadiusClient is an AP or VPN gateway allowed to ask FreeRADIUS.
type RadiusClient struct {
	Name    string `json:"name"`
	Address string `json:"address"` // IP or CIDR
	Secret  string `json:"secret"`  // sealed
}

// Radius is the RADIUS settings.
type Radius struct {
	Group   string         `json:"group"` // only its members may use RADIUS; "" = every enabled user
	Clients []RadiusClient `json:"clients"`
	Local   string         `json:"local"` // sealed secret of the 127.0.0.1 client (self-test)
}

// Token is an MCP token, a sync key or an API key: only its SHA-256 is kept. Scope is the
// API key's ("users" or "admin", tokens.go).
type Token struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hash     string `json:"hash"`
	Created  string `json:"created"`
	LastUsed string `json:"last_used,omitempty"`
	Scope    string `json:"scope,omitempty"`
	// MailDomains: what a sync key's mail server offers (maildomains.go).
	MailDomains []string `json:"mail_domains,omitempty"`
	// NoSecrets: a sync key that is told who the accounts are and never their password
	// hashes (a gateway on the edge of the network, sync.go).
	NoSecrets bool `json:"no_secrets,omitempty"`
	// RequireTOTP: a sync key whose POST /v1/sync/verify passes only accounts with an
	// authenticator app set up (verify.go).
	RequireTOTP bool `json:"require_totp,omitempty"`
	// SelfService: a sync key whose front end may do an employee's own business for them
	// (POST /v1/sync/self…, selfservice.go, docs/02 §9.5).
	SelfService bool `json:"self_service,omitempty"`
	// Features: the feature modules this sync key reads (features.go); none by default.
	Features []string `json:"features,omitempty"`
	// Phones: a sync key that is given the enrolled phones' public keys, for a system that
	// checks a phone's signature itself (sync.go, docs/04 §8); not by default.
	Phones bool `json:"phones,omitempty"`
	// Meeting: a sync key whose front end may ask for a meeting in a person's name
	// (POST /v1/sync/meeting, meetingmod.go, docs/02 §9.9); not by default.
	Meeting bool `json:"meeting,omitempty"`
}

// State is keelauthd's own data. Accounts themselves are in the engine.
type State struct {
	Version int `json:"version"`
	// Key: the internal link key. Only read from old state.json files (keelauthd before the
	// master key was wrapped kept the seed's key here): the seed carries it, and on the data
	// disk it would open master.wrap. Cleared at the start (masterkey.go).
	Key         string `json:"key,omitempty"`
	Listen      string `json:"listen"`       // internal link HTTP listener; "" = none
	HTTPSListen string `json:"https_listen"` // the LAN web page
	Domain      string `json:"domain"`       // Kanidm's domain, fixed at the first start
	// Engine: which account engine holds the accounts, fixed at the first start (engine.go):
	// EngineKanidm (Kanidm in the VM) or EngineNative (keelauthd's own store, accounts.json).
	Engine string `json:"engine,omitempty"`
	// Modules: the optional parts switched on or off by the admin (modules.go); absent = the
	// module's default.
	Modules map[string]bool `json:"modules,omitempty"`
	// FeatureConf: the admin's settings of the feature modules (features.go), by module name.
	FeatureConf map[string]*FeatureConf `json:"feature_conf,omitempty"`
	// Phones: the phones enrolled for logging in (phonemod.go, module phone).
	Phones   []phone.Device        `json:"phones,omitempty"`
	LDAPPort int                   `json:"ldap_port"`
	Admin    string                `json:"idm_admin,omitempty"` // sealed idm_admin password
	Users    map[string]*UserData  `json:"users"`
	Groups   map[string]*GroupData `json:"groups,omitempty"`
	Radius   Radius                `json:"radius"`
	BindPW   string                `json:"ldap_bind,omitempty"` // sealed password of BindAccount
	Tokens   []Token               `json:"tokens"`
	SyncKeys []Token               `json:"sync_keys"`
	// ServiceGroups: who may use a service (consumer id → a group's name: its members; "*":
	// every account). A service not in it is closed: nobody may use it (access.go).
	ServiceGroups map[string]string `json:"service_groups,omitempty"`
	// ClosedDefault: this state was written under the rule above. One from before 2026-11-15
	// (a service not in ServiceGroups was open to everybody) has its unbound services opened
	// by name once (closeByDefault), so that an upgrade locks nobody out.
	ClosedDefault bool    `json:"services_closed_default,omitempty"`
	APIKeys       []Token `json:"api_keys"`
	Revision      int64   `json:"revision"`
	BackupKeep    int     `json:"backup_keep"`
	// LoginKeep: how many days the login record is kept (docs/08); 0 = authlog.DefaultKeep
	LoginKeep     int     `json:"login_keep,omitempty"`
	LastBackup    string  `json:"last_backup,omitempty"`
	// SnapHourly / SnapDaily: how many ZFS snapshots of the data disk to keep (pull.go; nil =
	// the defaults 24 / 30). Pull: the backup machine's token and last fetch.
	SnapHourly *int      `json:"snap_hourly,omitempty"`
	SnapDaily  *int      `json:"snap_daily,omitempty"`
	Pull       PullState `json:"pull,omitzero"`
	// Timezone: what the page shows times in when keelAuth runs standalone (keel's own zone
	// otherwise, keelOS docs/47); "" = UTC.
	Timezone string `json:"timezone,omitempty"`
	// PasswordMinLength / PasswordStrength: the password rules Kanidm enforces (our fork reads
	// them from config.toml, docs/02 §3.14): 8-64 characters (0 = 8) and strict (zxcvbn score 4,
	// Kanidm's own rule) / normal (3) / length (no strength check; "" = length, the default).
	PasswordMinLength int    `json:"password_min_length,omitempty"`
	PasswordStrength  string `json:"password_strength,omitempty"`
	// SelfServiceWhere: where employees change their password and set up an authenticator:
	// "" / "page" = keelAuth's own page, "app" = another app (a sync key with self_service);
	// SelfServiceNote: what keelAuth's page tells them then ("" = the default text). docs/02 §9.5.
	SelfServiceWhere string `json:"self_service_where,omitempty"`
	SelfServiceNote  string `json:"self_service_note,omitempty"`
	// Meeting: the meeting module's settings (meetingmod.go, docs/02 §9.9); nil = not set up.
	Meeting *MeetingConf `json:"meeting,omitempty"`
	// OIDCRoles: per SSO application, what its groups mean there, as the application told us
	// (keelOS: keel-admins = admin…, PUT /v1/oidc/{name}/roles); the page shows them and offers
	// to make the missing groups
	OIDCRoles map[string]OIDCRoles `json:"oidc_roles,omitempty"`
	// Brand: the company's own name and logo on the page (brand.go): the name per language
	// (zh, en, ja; one left empty shows the first that is set), the logo file and its type.
	Brand Brand `json:"brand,omitempty"`
	// Devices: LDAP device accounts (Kanidm service accounts with a read-only API token as
	// their password, devices.go); the token itself is only in Kanidm (as its hash) and shown once
	Devices []Device `json:"devices,omitempty"`
}

// Device is one LDAP device account.
type Device struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Created     string `json:"created"`
	PasswordAt  string `json:"password_set_at"`
	// Features: the feature modules whose LDAP attributes this device reads; none by default.
	Features []string `json:"features,omitempty"`
	// Service: the service this device asks for: it finds the people who have that service
	// instead of those who have LDAP (a mail server that checks passwords over LDAP reads
	// the mail server's list, docs/02 §9.6). "" = LDAP itself.
	Service string `json:"service,omitempty"`
}

// OIDCRoles is one application's group meanings.
type OIDCRoles struct {
	By    string            `json:"by"`    // who said so ("keelOS")
	Roles map[string]string `json:"roles"` // group -> what it may do there
}

func (s *State) normalize() {
	if s.Version == 0 {
		s.Version = stateVersion
	}
	if s.HTTPSListen == "" {
		s.HTTPSListen = DefaultHTTPS
	}
	if s.LDAPPort == 0 {
		s.LDAPPort = DefaultLDAP
	}
	if s.Users == nil {
		s.Users = map[string]*UserData{}
	}
	if s.Groups == nil {
		s.Groups = map[string]*GroupData{}
	}
	if s.Radius.Clients == nil {
		s.Radius.Clients = []RadiusClient{}
	}
	if s.Tokens == nil {
		s.Tokens = []Token{}
	}
	if s.SyncKeys == nil {
		s.SyncKeys = []Token{}
	}
	if s.APIKeys == nil {
		s.APIKeys = []Token{}
	}
	if s.BackupKeep <= 0 {
		s.BackupKeep = DefaultKeep
	}
	for _, u := range s.Users {
		u.turnClipboard()
	}
}

// turnClipboard: rows of the computers list kept before 2026-12-07 said "no_clipboard" (true =
// closed, left out = open); they now say "clipboard" (true = open, and always there). A row
// without it is turned over, so every computer keeps what it had.
func (u *UserData) turnClipboard() {
	raw := u.Features["computers"]
	var rows []map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &rows) != nil {
		return
	}
	changed := false
	for _, r := range rows {
		if _, ok := r["clipboard"]; !ok {
			r["clipboard"] = r["no_clipboard"] != true
			changed = true
		}
		if _, ok := r["no_clipboard"]; ok {
			delete(r, "no_clipboard")
			changed = true
		}
	}
	if changed {
		u.Features["computers"], _ = json.Marshal(rows)
	}
}

// Clone is a deep copy, so a change can be prepared and thrown away.
func (s *State) Clone() *State {
	c := *s
	c.Users = map[string]*UserData{}
	for k, v := range s.Users {
		u := *v
		u.MailDomains = slices.Clone(v.MailDomains)
		u.Features = maps.Clone(v.Features)
		c.Users[k] = &u
	}
	c.Groups = map[string]*GroupData{}
	for k, v := range s.Groups {
		g := *v
		c.Groups[k] = &g
	}
	c.ServiceGroups = maps.Clone(s.ServiceGroups)
	c.Pull.Allow = slices.Clone(s.Pull.Allow)
	c.Modules = maps.Clone(s.Modules)
	c.Phones = slices.Clone(s.Phones)
	c.Radius.Clients = slices.Clone(s.Radius.Clients)
	c.Tokens = slices.Clone(s.Tokens)
	c.SyncKeys = slices.Clone(s.SyncKeys)
	for i := range c.SyncKeys {
		c.SyncKeys[i].MailDomains = slices.Clone(s.SyncKeys[i].MailDomains)
		c.SyncKeys[i].Features = slices.Clone(s.SyncKeys[i].Features)
	}
	c.APIKeys = slices.Clone(s.APIKeys)
	c.Devices = slices.Clone(s.Devices)
	for i := range c.Devices {
		c.Devices[i].Features = slices.Clone(s.Devices[i].Features)
	}
	if s.FeatureConf != nil {
		c.FeatureConf = map[string]*FeatureConf{}
		for k, v := range s.FeatureConf {
			c.FeatureConf[k] = v.clone()
		}
	}
	if s.OIDCRoles != nil {
		c.OIDCRoles = map[string]OIDCRoles{}
		for k, v := range s.OIDCRoles {
			r := OIDCRoles{By: v.By, Roles: map[string]string{}}
			for g, x := range v.Roles {
				r.Roles[g] = x
			}
			c.OIDCRoles[k] = r
		}
	}
	c.normalize()
	return &c
}

func (s *State) user(name string) *UserData {
	u := s.Users[name]
	if u == nil {
		u = &UserData{}
		s.Users[name] = u
	}
	return u
}

func (s *State) radiusClient(name string) *RadiusClient {
	for i := range s.Radius.Clients {
		if s.Radius.Clients[i].Name == name {
			return &s.Radius.Clients[i]
		}
	}
	return nil
}

// Marshal is state.json's text.
func (s *State) Marshal() []byte {
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// ParseState reads state.json's text.
func ParseState(b []byte) (*State, error) {
	st := &State{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, err
	}
	st.normalize()
	return st, nil
}

// LoadState reads state.json in dir; a missing file is a new state.
func LoadState(sy sys.Sys, dir string) (st *State, created bool, err error) {
	p := filepath.Join(dir, stateFile)
	b, err := sy.ReadFile(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		st, created = &State{}, true
	case err != nil:
		return nil, false, err
	default:
		if st, err = ParseState(b); err != nil {
			return nil, false, fmt.Errorf("%s: %v", p, err)
		}
	}
	st.normalize()
	return st, created, nil
}

// SaveState writes state.json atomically, root only.
func SaveState(sy sys.Sys, dir string, st *State) error {
	return sy.WriteFile(filepath.Join(dir, stateFile), st.Marshal(), statePerm)
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ValidName: lower-case letters, digits, - and _, a letter first, at most 32.
func ValidName(n string) bool { return nameRE.MatchString(n) }

// userNameRE: an account's name may also have dots inside (first.last, as mail addresses are;
// docs/02 §11): not first, not last, never two in a row. Groups and the rest keep nameRE.
var userNameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)*$`)

// ValidUserName: lower-case letters, digits, -, _ and inner dots, a letter first, at most 32.
func ValidUserName(n string) bool { return len(n) <= 32 && userNameRE.MatchString(n) }

// reserved names: the engine's own accounts and keelAuth's.
func reserved(n string) bool {
	switch n {
	case "admin", "idm_admin", "anonymous", "system", "dn", BindAccount:
		return true
	}
	return len(n) > 4 && n[:4] == "idm_"
}

// Password rules (State.PasswordMinLength / PasswordStrength, docs/02 §3.14). The defaults
// are a length people can remember and nothing else (user 2026-10-30: complexity rules are
// "反人类"; brute force is kept out by throttling and the second factor, docs/01).
const (
	DefaultPasswordMinLength = 8
	DefaultPasswordStrength  = "length"
)

// passwordScores: a strength name -> the zxcvbn score our Kanidm fork demands.
var passwordScores = map[string]int{"strict": 4, "normal": 3, "length": 0}

// PasswordPolicy: the rules in force (defaults for unset).
func (st *State) PasswordPolicy() (minLength int, strength string) {
	minLength, strength = st.PasswordMinLength, st.PasswordStrength
	if minLength == 0 {
		minLength = DefaultPasswordMinLength
	}
	if _, ok := passwordScores[strength]; !ok {
		strength = DefaultPasswordStrength
	}
	return
}
