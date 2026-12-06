package upload

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vulnpocalypse-collector/internal/hostfs"
)

// The service limit of a sealed report (privatequeue.MaxReport).
const maxSealedBody = 32 << 20

// The largest file of an advisory part (db/trivy.db of several releases).
const maxAdvisoryFile = 512 << 20

func (c Client) httpClient(timeout time.Duration) http.Client {
	if c.HTTP != nil {
		hc := *c.HTTP
		hc.CheckRedirect = errRedirect
		return hc
	}
	return http.Client{Timeout: timeout, CheckRedirect: errRedirect, Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 20 * time.Second, ForceAttemptHTTP2: true}}
}

// call sends one request without retries. A status other than 200 is an
// error with the message of the service.
func (c Client) call(ctx context.Context, method, path string, form url.Values, timeout time.Duration) (*http.Response, error) {
	if err := CheckURL(c.URL); err != nil {
		return nil, err
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, c.URL+path, body)
	if err != nil {
		return nil, err
	}
	if c.Key != "" {
		req.Header.Set("Authorization", "Bearer "+c.Key)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("User-Agent", c.UserAgent)
	hostfs.Say("%s %s", method, c.URL+path)
	hc := c.httpClient(timeout)
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return nil, &StatusError{Status: resp.StatusCode, Body: msg}
	}
	return resp, nil
}

// StatusError is an answer other than 200.
type StatusError struct {
	Status int
	Body   []byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("the service answered %d: %s", e.Status, oneLine(e.Body))
}

// Code is the error code of the answer ({"error": "code", ...}).
func (e *StatusError) Code() string {
	var v struct {
		Error string `json:"error"`
	}
	json.Unmarshal(e.Body, &v)
	return v.Error
}

// ReportKey is the public report key of the account: the collector seals the
// report to it.
func (c Client) ReportKey(ctx context.Context) ([]byte, error) {
	if c.Key == "" {
		return nil, errors.New("KEY is not set in the configuration")
	}
	resp, err := c.call(ctx, http.MethodGet, "/api/v2/report-key", nil, 30*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var v struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v); err != nil {
		return nil, fmt.Errorf("read the report key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(v.Key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("the report key of the service is not 32 bytes in base64")
	}
	return key, nil
}

// Advisories describes a downloaded advisory part.
type Advisories struct {
	UpdatedAt time.Time       // the time of the database
	Covered   map[string]bool // the releases in the part ("debian:13.2")
}

// AdvisoryPart downloads the advisories of the releases and package types
// into dir/db (the layout of the Trivy cache directory).
func (c Client) AdvisoryPart(ctx context.Context, releases, types []string, dir string) (Advisories, error) {
	var a Advisories
	if c.Key == "" {
		return a, errors.New("KEY is not set in the configuration")
	}
	q := url.Values{"release": releases, "type": types}
	resp, err := c.call(ctx, http.MethodGet, "/api/v2/advisory-db?"+q.Encode(), nil, 10*time.Minute)
	if err != nil {
		return a, err
	}
	defer resp.Body.Close()
	a.Covered = map[string]bool{}
	for _, r := range strings.Fields(resp.Header.Get("Covered-Releases")) {
		a.Covered[r] = true
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return a, fmt.Errorf("read the advisory database: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "db"), 0o700); err != nil {
		return a, err
	}
	want := map[string]bool{"db/trivy.db": true, "db/metadata.json": true}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return a, fmt.Errorf("read the advisory database: %w", err)
		}
		if !want[h.Name] || h.Typeflag != tar.TypeReg || h.Size > maxAdvisoryFile {
			return a, fmt.Errorf("the advisory database holds an unexpected file %q", h.Name)
		}
		delete(want, h.Name)
		f, err := os.OpenFile(filepath.Join(dir, filepath.FromSlash(h.Name)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return a, err
		}
		_, err = io.Copy(f, io.LimitReader(tr, maxAdvisoryFile))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return a, err
		}
	}
	if len(want) > 0 {
		return a, errors.New("the advisory database is incomplete")
	}
	meta, err := os.ReadFile(filepath.Join(dir, "db", "metadata.json"))
	if err != nil {
		return a, err
	}
	var m struct{ UpdatedAt time.Time }
	if err := json.Unmarshal(meta, &m); err != nil {
		return a, fmt.Errorf("read the advisory database metadata: %w", err)
	}
	a.UpdatedAt = m.UpdatedAt
	return a, nil
}

// KEVList downloads the whole CISA KEV list of the service (GET /api/v2/kev),
// so the collector counts the known exploited vulnerabilities without telling
// the service which ones the server has.
func (c Client) KEVList(ctx context.Context) (map[string]bool, error) {
	resp, err := c.call(ctx, http.MethodGet, "/api/v2/kev", nil, time.Minute)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var v struct {
		CVEs []string `json:"cves"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&v); err != nil {
		return nil, fmt.Errorf("read the KEV list: %w", err)
	}
	kev := make(map[string]bool, len(v.CVEs))
	for _, id := range v.CVEs {
		kev[id] = true
	}
	return kev, nil
}

// SendSealed sends the sealed report of the server.
func (c Client) SendSealed(ctx context.Context, serverID string, body []byte) (*Response, error) {
	if len(body) > maxSealedBody {
		return nil, errors.New("the sealed report exceeds the upload limit of 32 MiB")
	}
	return c.send(ctx, "/api/v2/reports/"+url.PathEscape(serverID), "", body)
}

// Device is a sign-in of the installer (the device flow of the service).
type Device struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
	URL        string `json:"verification_url"`
	Interval   int    `json:"interval"`
	ExpiresIn  int    `json:"expires_in"`
}

// StartSignIn asks the service for a sign-in code.
func (c Client) StartSignIn(ctx context.Context, name string) (*Device, error) {
	resp, err := c.call(ctx, http.MethodPost, "/api/v2/device", url.Values{"name": {name}}, 30*time.Second)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var d Device
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&d); err != nil || d.DeviceCode == "" || d.URL == "" {
		return nil, errors.New("the service did not start the sign-in")
	}
	if d.Interval < 1 {
		d.Interval = 5
	}
	return &d, nil
}

// WaitSignIn asks until the owner confirms the code in the browser and
// returns the collector key.
func (c Client) WaitSignIn(ctx context.Context, d *Device, sleep func(time.Duration)) (string, error) {
	deadline := time.Now().Add(time.Duration(d.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		sleep(time.Duration(d.Interval) * time.Second)
		resp, err := c.call(ctx, http.MethodPost, "/api/v2/device/token", url.Values{"device_code": {d.DeviceCode}}, 30*time.Second)
		var se *StatusError
		switch {
		case errors.As(err, &se) && se.Code() == "authorization_pending":
			continue
		case errors.As(err, &se) && se.Status == 429:
			d.Interval *= 2
			continue
		case err != nil:
			return "", err
		}
		var v struct {
			Key string `json:"key"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v)
		resp.Body.Close()
		if err != nil || v.Key == "" {
			return "", errors.New("the service did not send the collector key")
		}
		return v.Key, nil
	}
	return "", errors.New("the sign-in expired: run the installer again")
}
