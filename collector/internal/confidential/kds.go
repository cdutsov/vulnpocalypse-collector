package confidential

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"time"
)

func (p *Policy) refreshedSigningKey(ctx context.Context, reported [4]byte, fetch func(context.Context, string) ([]byte, error)) (*ecdsa.PublicKey, error) {
	params := url.Values{}
	for i, name := range [4]string{"blSPL", "teeSPL", "snpSPL", "ucodeSPL"} {
		params.Set(name, strconv.Itoa(int(reported[i])))
	}
	endpoint := "https://kdsintf.amd.com/vcek/v1/Milan/" + hex.EncodeToString(p.installed.chip) + "?" + params.Encode()
	der, err := fetch(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("AMD VCEK: %w", err)
	}
	refreshed, err := p.endorsement(cert)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(refreshed.chip, p.installed.chip) || refreshed.tcb != reported {
		return nil, errors.New("AMD VCEK does not match the enrolled chip and reported firmware")
	}
	return refreshed.key, nil
}

var kdsClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func fetchVCEK(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "js" {
		// Go's browser transport passes these options to Fetch.
		req.Header.Set("js.fetch:redirect", "error")
		req.Header.Set("js.fetch:credentials", "omit")
	}
	res, err := kdsClient.Do(req)
	if err != nil {
		return nil, errors.New("could not reach the AMD certificate service")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("AMD certificate service returned HTTP %d", res.StatusCode)
	}
	const maxVCEK = 8 << 10
	body, err := io.ReadAll(io.LimitReader(res.Body, maxVCEK+1))
	if err != nil || len(body) == 0 || len(body) > maxVCEK {
		return nil, errors.New("could not read the AMD VCEK certificate")
	}
	return body, nil
}
