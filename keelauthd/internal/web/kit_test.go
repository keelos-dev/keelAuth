package web

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// TestKitCopy: static/app/kit.js and static/kit.css are keelOS's kit as tools/kit/sync.sh copied
// it (the sums in kit.version): they are changed in keelOS and synced, never here.
func TestKitCopy(t *testing.T) {
	b, err := os.ReadFile("kit.version")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 2 || len(f[0]) != 64 {
			continue
		}
		c, err := os.ReadFile(f[1])
		sum := sha256.Sum256(c)
		if err != nil || hex.EncodeToString(sum[:]) != f[0] {
			t.Errorf("%s is not keelOS's kit as kit.version records it: change it in keelOS, then tools/kit/sync.sh", f[1])
		}
		n++
	}
	if n != 2 {
		t.Errorf("kit.version lists %d files, want 2 (kit.js, kit.css)", n)
	}
}
