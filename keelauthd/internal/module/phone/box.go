package phone

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// A box is data sealed for one phone's second key (Device.EncKey): whoever has the public
// key can make one, only that phone can open it (docs/04 §10; user, 2026-11-18: "为了以后能够
// 加密一些自己才能打开的文件，功能先有"). Nothing in keelAuth uses it yet; the format is fixed
// now so that phones enrolled today can open what is sealed later.
//
//	"KEELBOX1" (8 bytes) | sender's one-time P-256 public key (65 bytes, uncompressed)
//	| nonce (12 bytes) | AES-256-GCM(key, nonce, data, additional data = the 85 bytes before)
//
//	key = HKDF-SHA256(secret = ECDH(one-time key, phone's key) (32 bytes, the X coordinate),
//	                  salt = one-time public key | phone's public key (130 bytes),
//	                  info = "keelauth-box-v1", 32 bytes)
//
// Each of these is one call on a phone (CryptoKit: P256.KeyAgreement with the Secure Enclave,
// hkdfDerivedSymmetricKey, AES.GCM; Android Keystore: ECDH, then HKDF and AES/GCM).
const (
	boxMagic = "KEELBOX1"
	boxInfo  = "keelauth-box-v1"
	boxHead  = len(boxMagic) + 65 + 12
)

func encPublic(encKey string) (*ecdh.PublicKey, []byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(encKey)
	if err != nil {
		b, err = base64.StdEncoding.DecodeString(encKey)
	}
	if err != nil {
		return nil, nil, errors.New("enc_key: base64url")
	}
	pub, err := ecdh.P256().NewPublicKey(b)
	if err != nil || len(b) != 65 {
		return nil, nil, errors.New("enc_key: 65 bytes uncompressed P-256 point")
	}
	return pub, b, nil
}

func boxKey(secret, eph, to []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, secret, append(append([]byte{}, eph...), to...), boxInfo, 32)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(c)
}

// Seal makes a box of data for the phone whose second key is encKey.
func Seal(encKey string, data []byte) ([]byte, error) {
	to, toBytes, err := encPublic(encKey)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	secret, err := eph.ECDH(to)
	if err != nil {
		return nil, err
	}
	ephBytes := eph.PublicKey().Bytes()
	gcm, err := boxKey(secret, ephBytes, toBytes)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, boxHead+len(data)+gcm.Overhead())
	out = append(append(out, boxMagic...), ephBytes...)
	nonce := make([]byte, 12)
	rand.Read(nonce)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, data, out[:boxHead]), nil
}

// Open is the phone's side (phonesim and the tests; a real phone does this in its key store).
func Open(priv *ecdh.PrivateKey, box []byte) ([]byte, error) {
	if len(box) < boxHead+16 || string(box[:len(boxMagic)]) != boxMagic {
		return nil, errors.New("not a box")
	}
	ephBytes := box[len(boxMagic) : len(boxMagic)+65]
	eph, err := ecdh.P256().NewPublicKey(ephBytes)
	if err != nil {
		return nil, errors.New("not a box")
	}
	secret, err := priv.ECDH(eph)
	if err != nil {
		return nil, err
	}
	gcm, err := boxKey(secret, ephBytes, priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	data, err := gcm.Open(nil, box[boxHead-12:boxHead], box[boxHead:], box[:boxHead])
	if err != nil {
		return nil, errors.New("the box does not open with this key")
	}
	return data, nil
}

// EncodeEncKey writes a second key the way a phone sends it.
func EncodeEncKey(pub *ecdh.PublicKey) string { return base64.RawURLEncoding.EncodeToString(pub.Bytes()) }
