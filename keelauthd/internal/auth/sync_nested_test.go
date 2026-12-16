package auth

import (
	"strconv"
	"strings"
	"testing"

	"keelauth/internal/engine"
)

// docs/10: the sync gives nested groups flattened into persons; /v1/groups stays as it is.
func TestSyncNestedGroups(t *testing.T) {
	r, _ := newNativeRig(t)
	for _, n := range []string{"alice", "bob", "carol"} {
		r.ok("POST", "/v1/users", map[string]any{"name": n, "password": "orange-kettle-7"})
	}
	r.ok("POST", "/v1/groups", map[string]any{"name": "sales", "members": []string{"alice"}})
	r.ok("POST", "/v1/groups", map[string]any{"name": "fs-a", "members": []string{"sales"}})
	// two levels, and carol both directly and through fs-a
	r.ok("POST", "/v1/groups", map[string]any{"name": "all", "members": []string{"fs-a", "carol"}})
	r.ok("POST", "/v1/groups/sales/members", map[string]any{"add": []string{"carol"}})

	sync := func() (map[string]string, map[string]string, int64) {
		out := r.ok("GET", "/v1/sync/accounts", nil)
		gm, ug := map[string]string{}, map[string]string{}
		for _, g := range out["groups"].([]any) {
			g := g.(map[string]any)
			ms := []string{}
			for _, m := range g["members"].([]any) {
				ms = append(ms, m.(string))
			}
			gm[g["name"].(string)] = strings.Join(ms, ",")
		}
		for _, u := range out["users"].([]any) {
			u := u.(map[string]any)
			gs := []string{}
			for _, g := range u["groups"].([]any) {
				gs = append(gs, g.(string))
			}
			ug[u["name"].(string)] = strings.Join(gs, ",")
		}
		return gm, ug, int64(out["revision"].(float64))
	}
	gm, ug, rev := sync()
	if gm["fs-a"] != "alice,carol" || gm["all"] != "alice,carol" || gm["sales"] != "alice,carol" {
		t.Errorf("members: %v", gm)
	}
	if ug["alice"] != "all,fs-a,sales" || ug["carol"] != "all,fs-a,sales" || ug["bob"] != "" {
		t.Errorf("groups: %v", ug)
	}
	// /v1/groups: direct members and member groups, as before
	for _, g := range r.ok("GET", "/v1/groups", nil)["groups"].([]any) {
		if g := g.(map[string]any); g["name"] == "fs-a" && (len(g["members"].([]any)) != 0 || len(g["member_groups"].([]any)) != 1) {
			t.Errorf("GET /v1/groups fs-a: %v", g)
		}
	}
	for _, u := range r.ok("GET", "/v1/users", nil)["users"].([]any) {
		if u := u.(map[string]any); u["name"] == "alice" {
			if gs := u["groups"].([]any); len(gs) != 1 || gs[0] != "sales" {
				t.Errorf("GET /v1/users alice groups: %v", gs)
			}
		}
	}
	// bob into sales: the revision moves and fs-a has him
	r.ok("POST", "/v1/groups/sales/members", map[string]any{"add": []string{"bob"}})
	if out := r.ok("GET", "/v1/sync/accounts?since="+strconv.FormatInt(rev, 10), nil); out["unchanged"] == true {
		t.Fatal("adding to the department group did not raise the revision")
	}
	if gm, ug, _ = sync(); gm["fs-a"] != "alice,bob,carol" || ug["bob"] != "all,fs-a,sales" {
		t.Errorf("bob added: %v %v", gm, ug)
	}
	_, _, rev = sync()
	r.ok("POST", "/v1/groups/sales/members", map[string]any{"remove": []string{"bob"}})
	if r.s.State().Revision <= rev {
		t.Fatal("removing from the department group did not raise the revision")
	}
	if gm, ug, _ = sync(); gm["fs-a"] != "alice,carol" || ug["bob"] != "" {
		t.Errorf("bob removed: %v %v", gm, ug)
	}
	// the department group out of the permission group, then deleted
	_, _, rev = sync()
	r.ok("PATCH", "/v1/groups/fs-a", map[string]any{"members": []string{}})
	if r.s.State().Revision <= rev {
		t.Fatal("changing the permission group did not raise the revision")
	}
	r.ok("PATCH", "/v1/groups/fs-a", map[string]any{"members": []string{"sales"}})
	_, _, rev = sync()
	r.ok("DELETE", "/v1/groups/sales", nil)
	if r.s.State().Revision <= rev {
		t.Fatal("deleting the department group did not raise the revision")
	}
	if gm, ug, _ = sync(); gm["fs-a"] != "" || gm["all"] != "carol" || ug["alice"] != "" || ug["carol"] != "all" {
		t.Errorf("sales deleted: %v %v", gm, ug)
	}
	// the self status and verify answers count nesting too
	r.ok("POST", "/v1/groups", map[string]any{"name": "dept", "members": []string{"bob"}})
	r.ok("PATCH", "/v1/groups/fs-a", map[string]any{"members": []string{"dept"}})
	if gs := r.s.nestedGroupsOf("bob", []string{"dept"}); strings.Join(gs, ",") != "all,dept,fs-a" {
		t.Errorf("bob's groups for verify/self: %v", gs)
	}
}

// a loop of groups (longer than the API's direct check) ends; the bind account never shows.
func TestFlattenGroupsLoop(t *testing.T) {
	gs := []engine.Group{
		{Name: "a", Members: []string{"x"}, MemberGroups: []string{"b"}},
		{Name: "b", Members: []string{"y", "x"}, MemberGroups: []string{"c"}},
		{Name: "c", Members: []string{"z"}, MemberGroups: []string{"a", "gone"}},
	}
	members, memberOf := flattenGroups(gs)
	for _, n := range []string{"a", "b", "c"} {
		if strings.Join(members[n], ",") != "x,y,z" {
			t.Errorf("%s: %v", n, members[n])
		}
	}
	if strings.Join(memberOf["x"], ",") != "a,b,c" {
		t.Errorf("x: %v", memberOf["x"])
	}
	if strings.Join(groupsWith([]string{"b", "q"}, memberOf, "x"), ",") != "a,b,c,q" {
		t.Error("groupsWith")
	}
}
