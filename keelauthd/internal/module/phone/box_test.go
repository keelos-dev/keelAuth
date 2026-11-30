package phone

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"testing"
	"time"
)

// TestBox: a box opens with the phone's second key and with nothing else; a changed byte
// anywhere (header included) does not open.
func TestBox(t *testing.T) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	data := []byte("only the person may read this")
	box, err := Seal(EncodeEncKey(priv.PublicKey()), data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(priv, box); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := Open(other, box); err == nil {
		t.Fatal("another key opened the box")
	}
	for _, i := range []int{0, 10, 80, boxHead, len(box) - 1} {
		b := append([]byte{}, box...)
		b[i] ^= 1
		if _, err := Open(priv, b); err == nil {
			t.Fatalf("a box changed at byte %d opened", i)
		}
	}
	if b2, _ := Seal(EncodeEncKey(priv.PublicKey()), data); bytes.Equal(b2, box) {
		t.Fatal("two boxes of the same data are the same")
	}
	if _, err := Seal("AAAA", data); err == nil {
		t.Fatal("sealed for a key that is not one")
	}
	if got, err := Open(priv, mustSeal(t, priv, nil)); err != nil || len(got) != 0 {
		t.Fatalf("empty data: %v %v", got, err)
	}
}

func mustSeal(t *testing.T, priv *ecdh.PrivateKey, data []byte) []byte {
	b, err := Seal(EncodeEncKey(priv.PublicKey()), data)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestEncKey: the second key comes with the enrolment, signed by the first; not the first key
// itself, not without the signature, not signed for another code; a phone without one adds it
// once and never replaces it.
func TestEncKey(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	st := &memStore{}
	const o = "https://192.0.2.10:8443"
	s := &Service{Store: st, Origin: func() string { return o }, Enabled: func(string) bool { return true }, Now: func() time.Time { return now }}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key := EncodeKey(&priv.PublicKey)
	encPriv, _ := ecdh.P256().GenerateKey(rand.Reader)
	enc := EncodeEncKey(encPriv.PublicKey())
	code := func() string {
		u, _ := url.Parse(s.NewEnrolment("alice").URL)
		return u.Query().Get("c")
	}
	enrol := func(c, encKey, encSig string) (*Device, error) {
		return s.Enrol(c, "p", "ios", key, Sign(priv, "keelauth-enroll\n"+o+"\n"+c), encKey, encSig)
	}
	c := code()
	if _, err := enrol(c, enc, ""); err == nil {
		t.Fatal("second key without its signature")
	}
	if _, err := enrol(c, enc, Sign(priv, EncMessage(o, "another-code", enc))); err == nil {
		t.Fatal("second key signed for another enrolment")
	}
	if _, err := enrol(c, key, Sign(priv, EncMessage(o, c, key))); err == nil {
		t.Fatal("the signing key as the second key")
	}
	d, err := enrol(c, enc, Sign(priv, EncMessage(o, c, enc)))
	if err != nil || d.EncKey != enc || st.Devices()[0].EncKey != enc {
		t.Fatalf("enrol with a second key: %v %v", d, err)
	}
	if err := s.AddEncKey(d.ID, enc, Sign(priv, EncMessage(o, d.ID, enc))); err != ErrHasEncKey {
		t.Fatalf("replacing a second key: %v", err)
	}
	// a phone enrolled without one
	c = code()
	d2, err := enrol(c, "", "")
	if err != nil || d2.EncKey != "" {
		t.Fatalf("enrol without: %v %v", d2, err)
	}
	if err := s.AddEncKey(d2.ID, enc, Sign(priv, EncMessage(o, d.ID, enc))); err == nil {
		t.Fatal("added with a signature for another phone")
	}
	if err := s.AddEncKey(d2.ID, enc, Sign(priv, EncMessage(o, d2.ID, enc))); err != nil {
		t.Fatalf("add: %v", err)
	}
	var got string
	for _, x := range st.Devices() {
		if x.ID == d2.ID {
			got = x.EncKey
		}
	}
	if got != enc {
		t.Fatalf("stored: %q", got)
	}
	// and what is sealed for the stored key opens on the phone
	box, _ := Seal(got, []byte("x"))
	if out, err := Open(encPriv, box); err != nil || string(out) != "x" {
		t.Fatalf("open: %q %v", out, err)
	}
}
