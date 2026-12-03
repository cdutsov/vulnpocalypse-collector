package confidential

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
)

// OpenDownload checks the enrolled recipient and the attested signature before
// returning any decrypted findings from a dashboard download.
func OpenDownload(p *Policy, privateKey, body, signingKey []byte) ([]byte, error) {
	key, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(p.Recipient, key.PublicKey().Bytes()) {
		return nil, errors.New("local findings key differs from the enrolled recipient")
	}
	var download struct {
		Inventory Envelope `json:"inventory"`
		Outcome   *Result  `json:"outcome"`
	}
	if err := json.Unmarshal(body, &download); err != nil {
		return nil, err
	}
	if download.Outcome == nil {
		return nil, errors.New("the worker has not completed this report")
	}
	if err := VerifyResult(ed25519.PublicKey(signingKey), download.Inventory, *download.Outcome); err != nil {
		return nil, err
	}
	return Open(key, download.Outcome.Findings, Findings)
}
