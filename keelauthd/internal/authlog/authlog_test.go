package authlog

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLog(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	l := &Log{Dir: dir, Keep: 3, Now: func() time.Time { return now }}
	l.Add(Event{Name: "alice", Entry: Web, From: "192.0.2.1", OK: true})
	l.Add(Event{Name: "alice", Entry: LDAP, From: "192.0.2.2", Why: BadPassword}) // same instant: still ordered
	l.Add(Event{Name: "bob", Entry: Web, Why: Locked})
	l.Add(Event{Name: "bob", Entry: Web, Why: Locked}) // a repeat within the minute: left out
	l.AddQuiet(Event{Name: "device:printer", Entry: LDAP, From: "192.0.2.9", OK: true})
	l.AddQuiet(Event{Name: "device:printer", Entry: LDAP, From: "192.0.2.9", OK: true})
	all, more := l.Find(Query{})
	if len(all) != 4 || more {
		t.Fatalf("all = %d %v: %+v", len(all), more, all)
	}
	if all[0].Name != "device:printer" || all[3].Name != "alice" || !all[3].OK || !all[2].Time.After(all[3].Time) {
		t.Fatalf("order: %+v", all)
	}
	no := false
	if f, _ := l.Find(Query{OK: &no}); len(f) != 2 {
		t.Fatalf("failures: %+v", f)
	}
	if f, _ := l.Find(Query{Name: "ali", Like: true, Entry: LDAP}); len(f) != 1 || f[0].Why != BadPassword {
		t.Fatalf("like: %+v", f)
	}
	if f, _ := l.Find(Query{Name: "ali"}); len(f) != 0 {
		t.Fatalf("exact: %+v", f)
	}
	// pages
	p1, more := l.Find(Query{Limit: 3})
	if len(p1) != 3 || !more {
		t.Fatalf("page 1: %d %v", len(p1), more)
	}
	p2, more := l.Find(Query{Limit: 3, Before: p1[2].Time})
	if len(p2) != 1 || more || p2[0].Name != "alice" || !p2[0].OK {
		t.Fatalf("page 2: %+v %v", p2, more)
	}
	// the next minute the locked entry is kept again; the days pass
	now = now.Add(2 * time.Minute)
	l.Add(Event{Name: "bob", Entry: Web, Why: Locked})
	now = now.AddDate(0, 0, 1)
	l.Add(Event{Name: "alice", Entry: Web, Why: BadCode})
	now = now.AddDate(0, 0, 3) // day 1 and day 2 are past Keep = 3
	l.Add(Event{Name: "carol", Entry: OIDC, OK: true})
	if d := l.days(); len(d) != 1 || d[0] != "2026-11-05" {
		t.Fatalf("days: %v", d)
	}
	// a new process reads the files; a torn line does no harm
	f, _ := os.OpenFile(filepath.Join(dir, "2026-11-05.log"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"t":"2026-11-05T10:0`)
	f.Close()
	l2 := &Log{Dir: dir, Now: func() time.Time { return now }}
	if la := l2.LastOf("carol"); la.OK == nil || la.OK.Entry != OIDC || la.Fail != nil {
		t.Fatalf("last: %+v", la)
	}
	if la := l.LastOf("alice"); la.OK == nil || la.Fail == nil || la.Fail.Why != BadCode { // the process that saw them remembers
		t.Fatalf("last alice: %+v", la)
	}
	l.Forget("alice")
	if la := l.LastOf("alice"); la.OK != nil {
		t.Fatal("forgotten")
	}
}

func TestMaxBytes(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	l := &Log{Dir: dir, MaxBytes: 300, Now: func() time.Time { return now }}
	for i := 0; i < 4; i++ {
		l.Add(Event{Name: "alice", Entry: Web, OK: true})
		l.Add(Event{Name: "alice", Entry: Web, OK: true})
		now = now.AddDate(0, 0, 1)
	}
	if d := l.days(); len(d) >= 4 || d[len(d)-1] != "2026-11-04" {
		t.Fatalf("days: %v", d)
	}
}

func TestMemory(t *testing.T) {
	l := &Log{}
	l.Add(Event{Name: "alice", Entry: Web, OK: true})
	if f, _ := l.Find(Query{Name: "alice"}); len(f) != 1 {
		t.Fatalf("%+v", f)
	}
}

// The keep time is a setting: KeepFn is asked at each prune, and Prune applies a change at
// once (a shorter time removes the older days now, a longer one keeps them).
func TestKeepSetting(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, back := range []int{0, 50, 100, 200, 400} {
		d := now.AddDate(0, 0, -back).Format("2006-01-02")
		if err := os.WriteFile(filepath.Join(dir, d+".log"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keep := 365
	l := &Log{Dir: dir, Now: func() time.Time { return now }, KeepFn: func() int { return keep }}
	left := func() int {
		es, _ := os.ReadDir(dir)
		return len(es)
	}
	l.Prune()
	if l.KeepDays() != 365 || left() != 4 {
		t.Fatalf("365 days: keep %d, %d files left, want 4", l.KeepDays(), left())
	}
	keep = 90
	l.Prune()
	if left() != 2 {
		t.Fatalf("90 days: %d files left, want 2", left())
	}
	keep = 0 // not set: the default
	if l.KeepDays() != DefaultKeep {
		t.Fatalf("not set: %d, want %d", l.KeepDays(), DefaultKeep)
	}
}
