// Package authlog is the login record (docs/08): one entry for every time somebody proved,
// or failed to prove, who they are, at any of keelAuth's doors (the web page, a sync key's
// verify, LDAP binds, the SSO login, a phone). Append only, one file of JSON lines
// per UTC day under <data>/authlog; files older than Keep days are removed, and the oldest
// days go first when the directory outgrows MaxBytes. No database: keelauthd has no
// dependencies, and the questions asked are "the newest N of this account / of the failures".
package authlog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// The doors.
const (
	Web    = "web"    // keelAuth's own page (POST /login)
	Verify = "verify" // another system asking through a sync key, or keel
	Self   = "self"   // the self-service calls of a front end
	LDAP   = "ldap"
	OIDC   = "oidc"
)

// Why a login was refused.
const (
	BadPassword = "bad_password"
	BadCode     = "bad_code"   // the authenticator's code
	NoAccount   = "no_account" // nobody of this name
	Disabled    = "disabled"
	Locked      = "locked"      // too many failures: not even checked
	NotAllowed  = "not_allowed" // the account does not have this service
	Refused     = "refused"     // the door cannot say more (LDAP, SSO)
	Expired     = "password_expired"
	NoTOTP      = "totp_not_set"
)

// Event is one entry.
type Event struct {
	Time  time.Time `json:"t"`
	Name  string    `json:"name"`           // the account as typed (only names of a valid form are kept)
	Entry string    `json:"entry"`          // the door
	From  string    `json:"from,omitempty"` // the address it came from
	Via   string    `json:"via,omitempty"`  // through what: a sync key, a RADIUS client, "phone", "token"
	OK    bool      `json:"ok"`
	Why   string    `json:"why,omitempty"`
	// Client: when From is a gateway asking for somebody (verify, self): the address that
	// person came from, as the gateway reports it. Shown, never counted or locked by.
	Client string `json:"client,omitempty"`
}

// Last is what is remembered per account.
type Last struct {
	OK   *Event `json:"ok,omitempty"`   // the last success
	Fail *Event `json:"fail,omitempty"` // the last failure
}

const (
	DefaultKeep     = 90
	MinKeep         = 30   // a setting below this is taken for a slip
	MaxKeep         = 3650 // ten years
	DefaultMaxBytes = 256 << 20
	lockedEvery     = time.Minute // one "locked" entry per account, door and address in this time
	quietEvery      = time.Hour   // Quiet successes (device accounts binding all day)
)

// Log is the record. The zero value with no Dir keeps the last 1000 entries in memory (tests).
type Log struct {
	Dir      string
	Keep     int   // days, 0 = DefaultKeep
	// KeepFn, when set, is asked instead of Keep each time the record is pruned (the
	// setting login_keep; 0 = DefaultKeep). It must not take the caller's locks.
	KeepFn   func() int
	MaxBytes int64 // 0 = DefaultMaxBytes
	Now      func() time.Time

	mu     sync.Mutex
	f      *os.File
	day    string
	last   map[string]*Last
	prev   time.Time            // the newest entry's time: entries are strictly increasing
	seen   map[string]time.Time // the repeats that are left out
	mem    []Event
	loaded bool
	pruned string
}

func (l *Log) now() time.Time {
	if l.Now != nil {
		return l.Now().UTC()
	}
	return time.Now().UTC()
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

func (l *Log) file(day string) string { return filepath.Join(l.Dir, day+".log") }

// days: the days that have a file, oldest first.
func (l *Log) days() []string {
	if l.Dir == "" {
		return nil
	}
	es, _ := os.ReadDir(l.Dir)
	var out []string
	for _, e := range es {
		n := e.Name()
		if d := strings.TrimSuffix(n, ".log"); d != n && len(d) == 10 {
			if _, err := time.Parse("2006-01-02", d); err == nil {
				out = append(out, d)
			}
		}
	}
	sort.Strings(out)
	return out
}

func readDay(path string) []Event {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []Event
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil && !e.Time.IsZero() { // a torn last line is skipped
			out = append(out, e)
		}
	}
	return out
}

// load reads what is on disk once: the last success and failure of every account.
func (l *Log) load() {
	if l.loaded {
		return
	}
	l.loaded = true
	l.last = map[string]*Last{}
	l.seen = map[string]time.Time{}
	for _, d := range l.days() {
		for _, e := range readDay(l.file(d)) {
			l.note(e)
		}
	}
}

func (l *Log) note(e Event) {
	if e.Time.After(l.prev) {
		l.prev = e.Time
	}
	if e.Name == "" {
		return
	}
	la := l.last[e.Name]
	if la == nil {
		la = &Last{}
		l.last[e.Name] = la
	}
	c := e
	if e.OK {
		la.OK = &c
	} else {
		la.Fail = &c
	}
}

// Add records e (Time is set here). Quiet: a success that repeats all day (a device
// account's bind) is kept once an hour per account, door and address.
func (l *Log) Add(e Event) { l.add(e, false) }

// AddQuiet is Add for the successes that repeat all day.
func (l *Log) AddQuiet(e Event) { l.add(e, true) }

func (l *Log) add(e Event, quiet bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	now := l.now()
	if every := l.every(e, quiet); every > 0 {
		k := e.Entry + "\x00" + e.Name + "\x00" + e.From + "\x00" + e.Client + "\x00" + e.Why
		if t, ok := l.seen[k]; ok && now.Sub(t) < every {
			return
		}
		l.seen[k] = now
		if len(l.seen) > 10000 {
			for k, t := range l.seen {
				if now.Sub(t) > quietEvery {
					delete(l.seen, k)
				}
			}
		}
	}
	if !now.After(l.prev) {
		now = l.prev.Add(time.Nanosecond)
	}
	e.Time = now
	if len(e.Name) > 64 {
		e.Name = e.Name[:64]
	}
	l.note(e)
	if l.Dir == "" {
		l.mem = append(l.mem, e)
		if len(l.mem) > 1000 {
			l.mem = append(l.mem[:0], l.mem[len(l.mem)-1000:]...)
		}
		return
	}
	if d := dayOf(now); d != l.day || l.f == nil {
		if l.f != nil {
			l.f.Close()
			l.f = nil
		}
		if os.MkdirAll(l.Dir, 0o700) != nil {
			return
		}
		f, err := os.OpenFile(l.file(d), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		l.f, l.day = f, d
		l.prune(now)
	}
	b, _ := json.Marshal(e)
	l.f.Write(append(b, '\n'))
}

func (l *Log) every(e Event, quiet bool) time.Duration {
	switch {
	case !e.OK && e.Why == Locked:
		return lockedEvery
	case e.OK && quiet:
		return quietEvery
	}
	return 0
}

// KeepDays is how many days are kept now.
func (l *Log) KeepDays() int {
	keep := l.Keep
	if l.KeepFn != nil {
		keep = l.KeepFn()
	}
	if keep <= 0 {
		keep = DefaultKeep
	}
	return keep
}

// Prune applies the keep time now (after the setting changed) instead of at the next
// day's first entry. A shorter time removes the older days at once.
func (l *Log) Prune() {
	if l.Dir == "" {
		return
	}
	now := time.Now().UTC()
	if l.Now != nil {
		now = l.Now().UTC()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruned = ""
	l.prune(now)
}

// prune removes the days past Keep, then the oldest days while the directory is over
// MaxBytes (never today's). Once a day, when the day's file is opened.
func (l *Log) prune(now time.Time) {
	if l.pruned == dayOf(now) {
		return
	}
	l.pruned = dayOf(now)
	keep := l.KeepDays()
	max := l.MaxBytes
	if max <= 0 {
		max = DefaultMaxBytes
	}
	first := dayOf(now.AddDate(0, 0, -keep+1))
	days := l.days()
	var total int64
	size := map[string]int64{}
	for _, d := range days {
		if d < first {
			os.Remove(l.file(d))
			continue
		}
		if fi, err := os.Stat(l.file(d)); err == nil {
			size[d] = fi.Size()
			total += fi.Size()
		}
	}
	for _, d := range days {
		if total <= max || d >= dayOf(now) {
			break
		}
		if n, ok := size[d]; ok {
			os.Remove(l.file(d))
			total -= n
		}
	}
}

// Query asks for entries, newest first.
type Query struct {
	Name   string // this account ("" = all); Like: anything with this text in the name
	Like   bool
	OK     *bool     // only successes / only failures
	Entry  string    // only this door
	Before time.Time // older than this (the last entry of the page before)
	Limit  int       // 0 = 100, at most 1000
}

func (q *Query) match(e *Event) bool {
	switch {
	case q.Name != "" && !q.Like && e.Name != q.Name:
		return false
	case q.Name != "" && q.Like && !strings.Contains(e.Name, q.Name):
		return false
	case q.OK != nil && e.OK != *q.OK:
		return false
	case q.Entry != "" && e.Entry != q.Entry:
		return false
	case !q.Before.IsZero() && !e.Time.Before(q.Before):
		return false
	}
	return true
}

// Find answers q; more: there are older entries that match.
func (l *Log) Find(q Query) (out []Event, more bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	if q.Limit <= 0 {
		q.Limit = 100
	}
	if q.Limit > 1000 {
		q.Limit = 1000
	}
	out = []Event{}
	take := func(es []Event) bool { // false: full
		for i := len(es) - 1; i >= 0; i-- {
			if !q.match(&es[i]) {
				continue
			}
			if len(out) == q.Limit {
				more = true
				return false
			}
			out = append(out, es[i])
		}
		return true
	}
	if l.Dir == "" {
		take(l.mem)
		return out, more
	}
	days := l.days()
	for i := len(days) - 1; i >= 0; i-- {
		if !q.Before.IsZero() && days[i] > dayOf(q.Before) {
			continue
		}
		if !take(readDay(l.file(days[i]))) {
			break
		}
	}
	return out, more
}

// LastOf: the account's last success and last failure still in the record (nil: none).
func (l *Log) LastOf(name string) Last {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	if la := l.last[name]; la != nil {
		return *la
	}
	return Last{}
}

// Forget drops what is remembered of an account that is gone (its entries stay in the files).
func (l *Log) Forget(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	delete(l.last, name)
}
