// Package confidential seals a report to the report key of the account. The
// browser of the owner opens it (static/reportkey.js of the service) with the
// private key, which the service keeps only wrapped with a key derived from
// the password of the owner.
package confidential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

const domain = "vulnpocalypse-private-v1/"

// Report is the purpose of a sealed report: gzipped JSON
// {"report": ..., "targets": [...]}.
const Report = "report"

// Envelope is the wire encoding: an ephemeral X25519 sender key, X25519 with
// the recipient key, HKDF-SHA256 over the purpose and both keys, AES-256-GCM.
type Envelope struct {
	Data   []byte `json:"data"`
	Nonce  []byte `json:"nonce"`
	Sender []byte `json:"sender"`
}

func box(key *ecdh.PrivateKey, peer, sender, recipient []byte, purpose string) (cipher.AEAD, error) {
	if purpose != Report {
		return nil, errors.New("unknown envelope purpose")
	}
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	shared, err := key.ECDH(pub)
	if err != nil {
		return nil, err
	}
	info := domain + purpose + string(sender) + string(recipient)
	secret, err := hkdf.Key(sha256.New, shared, nil, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts data to the recipient key.
func Seal(recipient, data []byte, purpose string) (Envelope, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Envelope{}, err
	}
	sender := key.PublicKey().Bytes()
	aead, err := box(key, recipient, sender, recipient, purpose)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	return Envelope{Data: aead.Seal(nil, nonce, data, []byte(domain+purpose)), Nonce: nonce, Sender: sender}, nil
}

// Open decrypts an envelope with the private recipient key (tests; the
// browser opens the reports).
func Open(key *ecdh.PrivateKey, e Envelope, purpose string) ([]byte, error) {
	aead, err := box(key, e.Sender, e.Sender, key.PublicKey().Bytes(), purpose)
	if err != nil {
		return nil, err
	}
	if len(e.Nonce) != aead.NonceSize() {
		return nil, errors.New("invalid envelope nonce length")
	}
	return aead.Open(nil, e.Nonce, e.Data, []byte(domain+purpose))
}
