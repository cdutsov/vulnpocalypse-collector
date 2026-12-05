package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"vulnpocalypse-collector/internal/confidential"
	"vulnpocalypse-collector/internal/config"
	"vulnpocalypse-collector/internal/upload"
)

func runPrivacy(command string, args []string, out, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	key := flags.String("key-file", "", "local findings key file")
	policy := flags.String("attestation-policy", "", "local attestation policy file (default: the built-in production policy)")
	report := flags.String("report", "", "encrypted report downloaded from the dashboard")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	var err error
	switch {
	case flags.NArg() != 0:
		err = errors.New("unexpected command argument")
	case command == "privacy-attest":
		err = printSigningKey(*policy, out)
	case *key == "":
		err = errors.New("use --key-file to name the local findings key")
	case command == "privacy-keygen":
		err = createFindingsKey(*key, out)
	case *report == "":
		err = errors.New("provide --report")
	default:
		err = openPrivateReport(*key, *policy, *report, out)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func readPolicy(path string) (*confidential.Policy, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("attestation policy must be a regular file")
	}
	if err := config.CheckFile(info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil {
		return nil, err
	}
	if len(data) > 32768 {
		return nil, errors.New("attestation policy exceeds 32 KiB")
	}
	return confidential.ParsePolicy(data)
}

func createFindingsKey(path string, out io.Writer) error {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(key.Bytes())
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
	return err
}

// privacyPolicy reads the policy file, or without one gives the built-in
// production policy for recipient.
func privacyPolicy(path string, recipient []byte) (*confidential.Policy, error) {
	if path == "" {
		return confidential.ProductionPolicy(recipient)
	}
	return readPolicy(path)
}

func printSigningKey(policyPath string, out io.Writer) error {
	// attestation does not use the recipient
	policy, err := privacyPolicy(policyPath, make([]byte, 32))
	if err != nil {
		return err
	}
	if err := policy.RequireProduction(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	evidence, err := (upload.Client{}).Attest(ctx, policy)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, base64.StdEncoding.EncodeToString(evidence.SigningKey))
	return err
}

func openPrivateReport(keyPath, policyPath, reportPath string, out io.Writer) error {
	privateKey, err := os.Open(keyPath)
	if err != nil {
		return err
	}
	defer privateKey.Close()
	info, err := privateKey.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&077 != 0 || info.Size() != 32 {
		return errors.New("expected a 32-byte local key file with mode 0600")
	}
	data, err := io.ReadAll(io.LimitReader(privateKey, 33))
	if err != nil {
		return err
	}
	key, err := ecdh.X25519().NewPrivateKey(data)
	if err != nil {
		return errors.New("the findings key file is not an X25519 private key")
	}
	policy, err := privacyPolicy(policyPath, key.PublicKey().Bytes())
	if err != nil {
		return err
	}
	file, err := os.Open(reportPath)
	if err != nil {
		return err
	}
	defer file.Close()
	const maxDownload = 128 << 20
	body, err := io.ReadAll(io.LimitReader(file, maxDownload+1))
	if err != nil || len(body) > maxDownload {
		return errors.New("could not read the encrypted report file within its size limit")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	evidence, err := (upload.Client{}).Attest(ctx, policy)
	if err != nil {
		return err
	}
	plaintext, err := confidential.OpenDownload(policy, data, body, evidence.SigningKey)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(plaintext))
	return err
}
