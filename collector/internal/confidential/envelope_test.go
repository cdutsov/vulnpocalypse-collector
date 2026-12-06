package confidential

import (
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestSealOpen(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Seal(key.PublicKey().Bytes(), []byte("report"), Report)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(key, e, Report); err != nil || string(got) != "report" {
		t.Fatalf("open: %q %v", got, err)
	}
	e.Data[0] ^= 1
	if _, err := Open(key, e, Report); err == nil {
		t.Fatal("a changed envelope opened")
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	e.Data[0] ^= 1
	if _, err := Open(other, e, Report); err == nil {
		t.Fatal("another key opened the envelope")
	}
}
