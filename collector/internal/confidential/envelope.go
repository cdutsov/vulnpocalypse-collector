// Package confidential seals collector inventories and checks worker evidence.
package confidential

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
)

const domain = "vulnpocalypse-private-v1/"
const Inventory = "inventory"
const Findings = "findings"

// Envelope is the wire encoding. The field order is also used in result signatures.
type Envelope struct {
	Data   []byte `json:"data"`
	Nonce  []byte `json:"nonce"`
	Sender []byte `json:"sender"`
}

type Result struct {
	Findings  Envelope `json:"findings"`
	Signature []byte   `json:"signature"`
}

func box(key *ecdh.PrivateKey, peer, sender, recipient []byte, purpose string) (cipher.AEAD, error) {
	if purpose != Inventory && purpose != Findings {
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

func VerifyResult(key ed25519.PublicKey, job Envelope, result Result) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("invalid worker signing key")
	}
	body, err := json.Marshal([2]Envelope{job, result.Findings})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(body)
	if !ed25519.Verify(key, append([]byte(domain+"result/"), digest[:]...), result.Signature) {
		return errors.New("invalid result signature")
	}
	return nil
}
