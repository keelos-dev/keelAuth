package auth

import (
	"strings"
	"testing"
)

// Two RADIUS clients on one address: radiusd would not start at all (docs/08 §8).
func TestRadiusClientAddresses(t *testing.T) {
	r, _ := newNativeRig(t)
	r.ok("POST", "/v1/radius/clients", map[string]any{"name": "ap1", "address": "192.0.2.50"})
	if code, out, _ := r.call("POST", "/v1/radius/clients", "", map[string]any{"name": "ap2", "address": "192.0.2.50/32"}); code != 409 {
		t.Fatalf("same address: %d %v", code, out)
	}
	if code, out, _ := r.call("POST", "/v1/radius/clients", "", map[string]any{"name": "me", "address": "127.0.0.1"}); code != 409 {
		t.Fatalf("localhost: %d %v", code, out)
	}
	r.ok("POST", "/v1/radius/clients", map[string]any{"name": "ap2", "address": "192.0.2.51"})
	if code, out, _ := r.call("PATCH", "/v1/radius/clients/ap2", "", map[string]any{"address": "192.0.2.50"}); code != 409 {
		t.Fatalf("patch to the same address: %d %v", code, out)
	}
	r.ok("PATCH", "/v1/radius/clients/ap2", map[string]any{"address": "192.0.2.51"}) // its own address again is fine
	// an old state that has it: only the first is written
	r.s.update(func(st *State) error { st.Radius.Clients[1].Address = "192.0.2.50"; return nil }, false)
	if err := r.s.ApplyRadius(); err != nil {
		t.Fatal(err)
	}
	if c := string(r.sy.Files[RadClients]); !strings.Contains(c, "client ap1 {") || strings.Contains(c, "client ap2 {") {
		t.Fatalf("clients.conf: %s", c)
	}
}
