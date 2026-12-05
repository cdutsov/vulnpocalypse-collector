//go:build js && wasm

// This entry point runs in the isolated browser reader.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"syscall/js"

	"vulnpocalypse-collector/internal/confidential"
)

// open verifies the worker with the built-in production policy for the
// public key of the findings key and opens the downloaded report. Arguments:
// nonce, evidence, findings key, download.
func open(args []js.Value) ([]byte, error) {
	if len(args) != 4 {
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
	key, err := read(2, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	private, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, errors.New("the findings key file is not a Vulnpocalypse findings key")
	}
	policy, err := confidential.ProductionPolicy(private.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	nonce, err := read(0, 32)
	if err != nil {
		return nil, err
	}
	evidenceData, err := read(1, 8192)
	if err != nil {
		return nil, err
	}
	var evidence confidential.Evidence
	if err := json.Unmarshal(evidenceData, &evidence); err != nil {
		return nil, err
	}
	if err := policy.Verify(context.Background(), nonce, evidence); err != nil {
		return nil, err
	}
	download, err := read(3, 128<<20)
	if err != nil {
		return nil, err
	}
	return confidential.OpenDownload(policy, key, download, evidence.SigningKey)
}

// publicKey gives the public findings key of a findings key file.
func publicKey(_ js.Value, args []js.Value) any {
	if len(args) != 1 || !args[0].InstanceOf(js.Global().Get("Uint8Array")) || args[0].Length() != 32 {
		return map[string]any{"error": "the findings key file is not a Vulnpocalypse findings key"}
	}
	key := make([]byte, 32)
	defer clear(key)
	js.CopyBytesToGo(key, args[0])
	private, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return map[string]any{"error": "the findings key file is not a Vulnpocalypse findings key"}
	}
	return map[string]any{"publicKey": base64.StdEncoding.EncodeToString(private.PublicKey().Bytes())}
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
		execute := js.FuncOf(func(_ js.Value, callbacks []js.Value) any {
			resolve := callbacks[0]
			// Release the browser event loop so Fetch can complete during verification.
			go func() {
				plaintext, err := open(args)
				if err != nil {
					resolve.Invoke(map[string]any{"error": err.Error()})
					return
				}
				defer clear(plaintext)
				resolve.Invoke(map[string]any{"report": string(plaintext)})
			}()
			return nil
		})
		defer execute.Release()
		return js.Global().Get("Promise").New(execute)
	})
	js.Global().Set("vulnpocalypseOpen", fn)
	js.Global().Set("vulnpocalypseGenerateKey", js.FuncOf(generateKey))
	js.Global().Set("vulnpocalypsePublicKey", js.FuncOf(publicKey))
	select {}
}
