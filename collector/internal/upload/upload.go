// Package upload sends the report: one HTTPS POST of the gzip JSON to
// <URL>/api/v1/reports with the key in the Authorization header.
package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/report"
)

// Client sends reports.
type Client struct {
	URL       string // base URL, for example https://vulnpocalypse.ch
	Key       string
	UserAgent string
	HTTP      *http.Client
	Retries   int           // retries after the first attempt (default 3)
	Backoff   time.Duration // first wait, doubled each retry (default 5 s)
	Sleep     func(time.Duration)
}

// Response is the answer of the service (schema/examples/upload-answer.json):
// {"id": 12, "server": {"id": 5, "uuid": "...", "name": "web-1"},
// "dashboard_url": "https://.../dashboard/servers/5", "warnings": [...]}.
type Response struct {
	Status int      `json:"-"`
	Body   []byte   `json:"-"`
	ID     int64    `json:"id"`
	Server Server   `json:"server"`
	URL    string   `json:"dashboard_url"`
	Warn   []string `json:"warnings"`
}

// Server is the server row the report was stored under.
type Server struct {
	ID   int64  `json:"id"`
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

// Gzip compresses the payload.
func Gzip(payload []byte) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(payload)
	zw.Close()
	return buf.Bytes()
}

// CheckURL accepts https URLs, and plain http only for the host names
// localhost, 127.0.0.1 and ::1 (local tests).
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("URL %q is not a valid URL", raw)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"):
		return nil
	}
	return fmt.Errorf("URL %q: the collector sends only over https", raw)
}

// errRedirect stops the client at the first redirect: the report goes to one
// URL only, and a redirect is answered as an error.
func errRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Send posts the gzip payload. It retries on network errors, 408, 429 and
// 5xx answers, waiting Backoff, then twice as long each time, or what
// Retry-After asks. A Retry-After over 5 minutes (a limit of the hour) ends
// the tries: the error says when to send again. It does not follow
// redirects, and a 2xx answer counts only when it names the stored report.
func (c Client) Send(ctx context.Context, gz []byte) (*Response, error) {
	return c.send(ctx, "/api/v1/reports", "gzip", gz)
}

func (c Client) send(ctx context.Context, path, encoding string, body []byte) (*Response, error) {
	if err := CheckURL(c.URL); err != nil {
		return nil, err
	}
	if c.Key == "" {
		return nil, errors.New("KEY is not set in the configuration")
	}
	var hc http.Client
	if c.HTTP != nil {
		hc = *c.HTTP
	} else {
		// HTTPS_PROXY and NO_PROXY of the environment apply
		hc = http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment, TLSHandshakeTimeout: 20 * time.Second, ForceAttemptHTTP2: true}}
	}
	hc.CheckRedirect = errRedirect
	retries, wait := c.Retries, c.Backoff
	if retries == 0 {
		retries = 3
	}
	if retries < 0 {
		retries = 0
	}
	if wait == 0 {
		wait = 5 * time.Second
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	url := c.URL + path
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			hostfs.Say("wait %s, then try again (%d of %d)", wait, attempt, retries)
			sleep(wait)
			wait *= 2
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.Key)
		req.Header.Set("Content-Type", "application/json")
		if encoding != "" {
			req.Header.Set("Content-Encoding", encoding)
		}
		req.Header.Set("User-Agent", c.UserAgent)
		hostfs.Say("POST %s (%d bytes)", url, len(body))
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		r := &Response{Status: resp.StatusCode, Body: body}
		jsonErr := json.Unmarshal(body, r)
		hostfs.Say("answer %d", resp.StatusCode)
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return r, fmt.Errorf("the service answered %d with a redirect to %q; the collector does not follow redirects, check URL in collector.conf",
				resp.StatusCode, report.Clip(resp.Header.Get("Location"), 200))
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if jsonErr != nil || r.ID <= 0 {
				return r, fmt.Errorf("the service answered %d without a report id, so the report was not stored: %s", resp.StatusCode, oneLine(body))
			}
			return r, nil
		}
		lastErr = fmt.Errorf("the service answered %d: %s", resp.StatusCode, oneLine(body))
		if resp.StatusCode != 408 && resp.StatusCode != 429 && resp.StatusCode < 500 {
			return r, lastErr
		}
		if s := resp.Header.Get("Retry-After"); s != "" {
			if n, err := strconv.Atoi(s); err == nil && n > 0 {
				if n > 300 {
					return r, lastErr
				}
				wait = time.Duration(n) * time.Second
			}
		}
	}
	return nil, lastErr
}

// oneLine shortens an error answer; the service answers
// {"error": "code", "message": "...", "url": "...", "problems": ["/path: ..."]}
// (schema/examples/upload-error.json).
func oneLine(body []byte) string {
	var e struct {
		Error    string   `json:"error"`
		Message  string   `json:"message"`
		URL      string   `json:"url"`
		Problems []string `json:"problems"`
	}
	if json.Unmarshal(body, &e) == nil && (e.Message != "" || e.Error != "") {
		msg := e.Message
		if msg == "" {
			msg = e.Error
		}
		if len(e.Problems) > 0 {
			n := len(e.Problems)
			if n > 5 {
				n = 5
			}
			msg += " (" + strings.Join(e.Problems[:n], "; ") + ")"
		}
		if e.URL != "" {
			msg += " " + e.URL
		}
		return msg
	}
	s := strings.Join(strings.Fields(string(body)), " ")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Save writes the sent payload and the answer to the state directory:
// last-payload.json.gz and last-response.json (mode 600).
func Save(dir string, gz []byte, resp *Response) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "last-payload.json.gz"), gz); err != nil {
		return err
	}
	if resp != nil {
		out := resp.Body
		if !json.Valid(out) {
			out, _ = json.Marshal(map[string]any{"status": resp.Status, "body": string(resp.Body)})
		}
		return writeFile(filepath.Join(dir, "last-response.json"), out)
	}
	return nil
}

func writeFile(name string, b []byte) error {
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	hostfs.Say("write %s", name)
	return os.Rename(tmp, name)
}
