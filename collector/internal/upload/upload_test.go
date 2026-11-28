package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder is a throwaway HTTP server on 127.0.0.1:18431 (the collector port
// range of AGENTS.md) that records each request and answers from a list.
type recorder struct {
	mu         sync.Mutex
	reqs       []recorded
	answers    []int
	retryAfter string // of a 429 answer (default 7)
	srv        *http.Server
	url        string
}

type recorded struct {
	method, path, auth, ctype, enc, ua string
	body                               []byte // after gunzip
}

func newRecorder(t *testing.T, answers ...int) *recorder {
	ln, err := net.Listen("tcp", "127.0.0.1:18431")
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0") // the port is taken: any free one
		if err != nil {
			t.Fatal(err)
		}
	}
	r := &recorder{answers: answers, url: "http://" + ln.Addr().String()}
	r.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		zr, err := gzip.NewReader(req.Body)
		var body []byte
		if err == nil {
			body, _ = io.ReadAll(zr)
		}
		r.mu.Lock()
		r.reqs = append(r.reqs, recorded{req.Method, req.URL.Path, req.Header.Get("Authorization"), req.Header.Get("Content-Type"),
			req.Header.Get("Content-Encoding"), req.Header.Get("User-Agent"), body})
		code := 200
		if len(r.answers) > 0 {
			code, r.answers = r.answers[0], r.answers[1:]
		}
		ra := r.retryAfter
		r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if code == 429 {
			if ra == "" {
				ra = "7"
			}
			w.Header().Set("Retry-After", ra)
		}
		w.WriteHeader(code)
		if code == 200 {
			io.WriteString(w, `{"id":42,"server":{"id":7,"uuid":"6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b","name":"web-1"},"dashboard_url":"https://vulnpocalypse.example/servers/7"}`)
		} else {
			io.WriteString(w, `{"error":"x","message":"try later"}`)
		}
	})}
	go r.srv.Serve(ln)
	t.Cleanup(func() { r.srv.Close() })
	return r
}

func TestSendRetriesOn503(t *testing.T) {
	rec := newRecorder(t, 503, 429, 200)
	var waits []time.Duration
	c := Client{URL: rec.url, Key: "vp_secret_key", UserAgent: "vulnpocalypse-collector/test", Backoff: time.Second,
		Sleep: func(d time.Duration) { waits = append(waits, d) }}
	payload := []byte(`{"schema":"vulnpocalypse.report/v1"}`)
	resp, err := c.Send(context.Background(), Gzip(payload))
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != 42 || resp.Server.ID != 7 || resp.URL != "https://vulnpocalypse.example/servers/7" {
		t.Errorf("response %+v", resp)
	}
	if len(rec.reqs) != 3 {
		t.Fatalf("want 3 requests, got %d", len(rec.reqs))
	}
	// 1 s, then 2 s; the 429 asked for 7 s
	if len(waits) != 2 || waits[0] != time.Second || waits[1] != 7*time.Second {
		t.Errorf("waits %v", waits)
	}
	r := rec.reqs[2]
	if r.method != "POST" || r.path != "/api/v1/reports" || r.auth != "Bearer vp_secret_key" || r.ctype != "application/json" ||
		r.enc != "gzip" || r.ua != "vulnpocalypse-collector/test" || !bytes.Equal(r.body, payload) {
		t.Errorf("request %+v", r)
	}
}

func TestSendGivesUp(t *testing.T) {
	rec := newRecorder(t, 503, 503, 503, 503, 503)
	c := Client{URL: rec.url, Key: "k", Sleep: func(time.Duration) {}}
	_, err := c.Send(context.Background(), Gzip([]byte("{}")))
	if err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "try later") {
		t.Fatalf("err %v", err)
	}
	if len(rec.reqs) != 4 {
		t.Errorf("want 1 + 3 retries, got %d requests", len(rec.reqs))
	}
}

// A limit of the hour (Retry-After over 5 minutes) ends the tries at once:
// the next tries in the next minutes would be refused as well.
func TestSendStopsAtHourlyLimit(t *testing.T) {
	rec := newRecorder(t, 429, 200)
	rec.retryAfter = "1500"
	c := Client{URL: rec.url, Key: "k", Sleep: func(time.Duration) { t.Error("no wait expected") }}
	resp, err := c.Send(context.Background(), Gzip([]byte("{}")))
	if err == nil || resp == nil || resp.Status != 429 || len(rec.reqs) != 1 {
		t.Fatalf("err %v resp %+v requests %d", err, resp, len(rec.reqs))
	}
}

func TestSendNoRetryOn401(t *testing.T) {
	rec := newRecorder(t, 401)
	c := Client{URL: rec.url, Key: "k", Sleep: func(time.Duration) { t.Error("no wait expected") }}
	resp, err := c.Send(context.Background(), Gzip([]byte("{}")))
	if err == nil || resp == nil || resp.Status != 401 || len(rec.reqs) != 1 {
		t.Fatalf("err %v resp %+v requests %d", err, resp, len(rec.reqs))
	}
}

// Review A2: when the server limit of the plan refuses a report, the answer
// of the service reaches the terminal (or the journal of the timer) whole: the
// message with the server name and the link to the billing page, after one
// request (the code of the released collector 0.2.2).
func TestSendServerLimitMessage(t *testing.T) {
	msg := "The report of web-2 was not stored. The Free plan has 1 server and the account has 1. " +
		"Choose a paid plan on the billing page, or delete a server on the dashboard."
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"server_limit","message":"`+msg+`","url":"https://vulnpocalypse.example/dashboard/billing"}`)
	}))
	defer srv.Close()
	c := Client{URL: srv.URL, Key: "k", Sleep: func(time.Duration) { t.Error("no wait expected") }}
	_, err := c.Send(context.Background(), Gzip([]byte("{}")))
	want := "the service answered 403: " + msg + " https://vulnpocalypse.example/dashboard/billing"
	if err == nil || err.Error() != want || n != 1 {
		t.Fatalf("err %v after %d requests, want %q", err, n, want)
	}
}

func TestSendNetworkErrorRetries(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	url := "http://" + ln.Addr().String()
	ln.Close() // nothing listens there now
	n := 0
	c := Client{URL: url, Key: "k", Retries: 2, Sleep: func(time.Duration) { n++ }}
	if _, err := c.Send(context.Background(), Gzip([]byte("{}"))); err == nil {
		t.Fatal("want an error")
	}
	if n != 2 {
		t.Errorf("waits %d", n)
	}
}

func TestOnlyHTTPS(t *testing.T) {
	c := Client{URL: "http://vulnpocalypse.example", Key: "k"}
	if _, err := c.Send(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("err %v", err)
	}
}

func TestSave(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	gz := Gzip([]byte(`{"a":1}`))
	if err := Save(dir, gz, &Response{Status: 200, Body: []byte(`{"id":3}`)}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "last-payload.json.gz"))
	if !bytes.Equal(b, gz) {
		t.Error("payload copy differs")
	}
	fi, _ := os.Stat(filepath.Join(dir, "last-response.json"))
	if fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("last-response.json mode %v", fi)
	}
	Save(dir, gz, &Response{Status: 502, Body: []byte("<html>bad gateway</html>")})
	r, _ := os.ReadFile(filepath.Join(dir, "last-response.json"))
	if !strings.Contains(string(r), `"status":502`) {
		t.Errorf("non-JSON answer kept as %s", r)
	}
}
