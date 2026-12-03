package upload

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vulnpocalypse-collector/internal/confidential"
)

const maxPrivateBody = 12 << 20

// Attest obtains fresh evidence from the configured worker and verifies it.
func (c Client) Attest(ctx context.Context, policy *confidential.Policy) (confidential.Evidence, error) {
	workerURL, err := url.Parse(policy.Endpoint)
	if err != nil || workerURL.Host == "" || workerURL.User != nil || workerURL.RawQuery != "" ||
		workerURL.Fragment != "" || (workerURL.Scheme != "https" && workerURL.Scheme != "http") {
		return confidential.Evidence{}, errors.New("invalid attestation endpoint")
	}
	cn := make([]byte, 32)
	if _, err := rand.Read(cn); err != nil {
		return confidential.Evidence{}, err
	}
	challenge, err := json.Marshal(struct {
		Nonce []byte `json:"nonce"`
	}{cn})
	if err != nil {
		return confidential.Evidence{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(workerURL.String(), "/")+"/attest", bytes.NewReader(challenge))
	if err != nil {
		return confidential.Evidence{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := http.Client{Timeout: 15 * time.Second, CheckRedirect: errRedirect}
	if c.HTTP != nil {
		hc.Transport = c.HTTP.Transport
	}
	response, err := hc.Do(req)
	if err != nil {
		return confidential.Evidence{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return confidential.Evidence{}, fmt.Errorf("attestation returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || len(body) > 8192 {
		return confidential.Evidence{}, errors.New("could not read attestation evidence")
	}
	var evidence confidential.Evidence
	if err := json.Unmarshal(body, &evidence); err != nil {
		return confidential.Evidence{}, err
	}
	if err := policy.Verify(ctx, cn, evidence); err != nil {
		return confidential.Evidence{}, err
	}
	return evidence, nil
}

// SealReport checks a fresh challenge before encrypting a gzipped report.
func (c Client) SealReport(ctx context.Context, policy *confidential.Policy, gz []byte) (confidential.Envelope, error) {
	if err := policy.RequireProduction(); err != nil {
		return confidential.Envelope{}, err
	}
	evidence, err := c.Attest(ctx, policy)
	if err != nil {
		return confidential.Envelope{}, err
	}
	payload, err := json.Marshal(struct {
		Recipient []byte `json:"recipient"`
		Report    []byte `json:"report_gzip"`
	}{policy.Recipient, gz})
	if err != nil {
		return confidential.Envelope{}, err
	}
	return confidential.Seal(evidence.Key, payload, confidential.Inventory)
}

// SendEncrypted retries with the same envelope so the relay can deduplicate it.
func (c Client) SendEncrypted(ctx context.Context, serverID string, envelope confidential.Envelope) (*Response, error) {
	body, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	if len(body) > maxPrivateBody {
		return nil, errors.New("the encrypted report exceeds the upload limit")
	}
	return c.send(ctx, "/api/v2/inventories/"+url.PathEscape(serverID), "", body)
}
