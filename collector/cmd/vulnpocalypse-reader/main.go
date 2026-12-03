//go:build js && wasm

// This entry point runs in the isolated browser reader and does not use HTTP.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"syscall/js"

	"vulnpocalypse-collector/internal/confidential"
)

func open(args []js.Value) ([]byte, error) {
	if len(args) != 5 {
		return nil, errors.New("incorrect arguments for the local reader")
	}
	read := func(index, max int) ([]byte, error) {
		value := args[index]
		if !value.InstanceOf(js.Global().Get("Uint8Array")) || value.Length() > max {
			return nil, errors.New("reader input exceeds the size limit or has the wrong type")
		}
		data := make([]byte, value.Length())
		js.CopyBytesToGo(data, value)
		return data, nil
	}
	policyData, err := read(0, 32768)
	if err != nil {
		return nil, err
	}
	policy, err := confidential.ParsePolicy(policyData)
	if err != nil {
		return nil, err
	}
	nonce, err := read(1, 32)
	if err != nil {
		return nil, err
	}
	evidenceData, err := read(2, 8192)
	if err != nil {
		return nil, err
	}
	var evidence confidential.Evidence
	if err := json.Unmarshal(evidenceData, &evidence); err != nil {
		return nil, err
	}
	if err := policy.Verify(nonce, evidence); err != nil {
		return nil, err
	}
	key, err := read(3, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	download, err := read(4, 37<<20)
	if err != nil {
		return nil, err
	}
	return confidential.OpenDownload(policy, key, download, evidence.SigningKey)
}

func generateKey(_ js.Value, _ []js.Value) any {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	private := key.Bytes()
	defer clear(private)
	output := js.Global().Get("Uint8Array").New(len(private))
	js.CopyBytesToJS(output, private)
	return map[string]any{
		"privateKey": output,
		"publicKey":  base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
	}
}

func main() {
	fn := js.FuncOf(func(_ js.Value, args []js.Value) any {
		plaintext, err := open(args)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer clear(plaintext)
		return map[string]any{"report": string(plaintext)}
	})
	js.Global().Set("vulnpocalypseOpen", fn)
	js.Global().Set("vulnpocalypseGenerateKey", js.FuncOf(generateKey))
	select {}
}
