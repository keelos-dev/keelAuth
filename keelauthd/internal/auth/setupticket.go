package auth

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"
	"time"
)

// The setup ticket (docs/09 §4.2 (a)): verify (or verify/code) has just proved a person with
// the password and the authenticator's code, and answers setup_needed because something is
// still to be done (an administrator reset the password, say). The code is used up then: a
// code passes once. So that answer carries a ticket, and the self/* calls that follow take it
// in place of a code: the code is checked once for the whole visit. The ticket is bound to
// the sync key and the account, lives a few minutes, and holds only while the account still
// has something to do; the password is still asked on every call.

const setupTicketTTL = 10 * time.Minute

type setupTicket struct {
	name, key string
	expires   time.Time
}

var (
	setupMu      sync.Mutex
	setupTickets = map[string]setupTicket{} // by ticket
)

// setupTicketFor makes a ticket for name through the key.
func (s *Server) setupTicketFor(name string, key *Token) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	t := hex.EncodeToString(b)
	now := s.now()
	setupMu.Lock()
	defer setupMu.Unlock()
	for id, v := range setupTickets {
		if now.After(v.expires) {
			delete(setupTickets, id)
		}
	}
	setupTickets[t] = setupTicket{name, key.Name, now.Add(setupTicketTTL)}
	return t
}

// setupTicketHolds: the ticket is one for name through key, not expired, and the account
// still has something to do (a ticket left over once it is done is thrown away).
func (s *Server) setupTicketHolds(ticket, name string, key *Token) bool {
	if ticket == "" || key == nil {
		return false
	}
	setupMu.Lock()
	v, ok := setupTickets[ticket]
	if ok && s.now().After(v.expires) {
		delete(setupTickets, ticket)
		ok = false
	}
	setupMu.Unlock()
	if !ok || v.name != name || v.key != key.Name {
		return false
	}
	if len(s.selfNeeds(name, key)) == 0 {
		setupDrop(name)
		return false
	}
	return true
}

// setupDrop throws away the account's tickets (its setting up is done).
func setupDrop(name string) {
	setupMu.Lock()
	defer setupMu.Unlock()
	for id, v := range setupTickets {
		if v.name == name {
			delete(setupTickets, id)
		}
	}
}

// setupNeeded: verify's answer for an account not finished: 403 setup_needed with what
// POST /v1/sync/self would say (needs, password_rules, totp, must_change, …) and a ticket
// for the self/* calls, so the front end does not ask self with the same code again.
func (s *Server) setupNeeded(name string, key *Token) error {
	extra := map[string]any{}
	if st, err := s.selfStatus(name, key); err == nil {
		if m, ok := st.(map[string]any); ok {
			extra = m
		}
	}
	if t := s.setupTicketFor(name, key); t != "" {
		extra["setup_ticket"] = t
		extra["setup_ticket_expires_s"] = int(setupTicketTTL.Seconds())
	}
	return codedWith(http.StatusForbidden, "setup_needed", extra, "the password or the authenticator app is still to be set up (needs says which)")
}
