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

// opened is the decrypted report and, if the download holds one, the
// previous result or why it could not be opened.
type opened struct {
	report, previous []byte
	previousError    string
}

// open verifies the worker with the built-in production policy for the
// public key of the findings key and opens the downloaded report and its
// previous result. Arguments: nonce, evidence, findings key, download.
func open(args []js.Value) (*opened, error) {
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
	download, err := read(3, 256<<20)
	if err != nil {
		return nil, err
	}
	report, err := confidential.OpenDownload(policy, key, download, evidence.SigningKey)
	if err != nil {
		return nil, err
	}
	out := &opened{report: report}
	var withPrevious struct {
		Previous json.RawMessage `json:"previous"`
	}
	if err := json.Unmarshal(download, &withPrevious); err == nil && len(withPrevious.Previous) > 0 && string(withPrevious.Previous) != "null" {
		// A result of an earlier worker image carries another signing key.
		out.previous, err = confidential.OpenDownload(policy, key, withPrevious.Previous, evidence.SigningKey)
		if err != nil {
			out.previousError = err.Error()
		}
	}
	return out, nil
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
				result, err := open(args)
				if err != nil {
					resolve.Invoke(map[string]any{"error": err.Error()})
					return
				}
				defer clear(result.report)
				defer clear(result.previous)
				answer := map[string]any{"report": string(result.report)}
				if result.previous != nil {
					answer["previous"] = string(result.previous)
				}
				if result.previousError != "" {
					answer["previousError"] = result.previousError
				}
				resolve.Invoke(answer)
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
