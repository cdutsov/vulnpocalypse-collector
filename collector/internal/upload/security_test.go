package upload

// Regression tests for findings of the phase 3 reviews: A-5 and A-6 of
// log/review-security.md.

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type recordRT struct{ reqs []*http.Request }

func (r *recordRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.reqs = append(r.reqs, req)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":1}`)), Header: http.Header{}}, nil
}

// A-5: plain http is allowed only for the exact host names localhost,
// 127.0.0.1 and ::1; look-alike names are refused before anything is sent.
func TestPlainHTTPOnlyForLocalHosts(t *testing.T) {
	for _, u := range []string{"http://localhost.attacker.example", "http://127.0.0.1.nip.io", "http://localhost@attacker.example",
		"http://[::1].attacker.example", "ftp://localhost", "vulnpocalypse.example", "http://10.0.0.1"} {
		rt := &recordRT{}
		c := Client{URL: u, Key: "vp_secret", HTTP: &http.Client{Transport: rt}, Retries: -1}
		if _, err := c.Send(context.Background(), Gzip([]byte(`{}`))); err == nil || len(rt.reqs) != 0 {
			t.Errorf("%s: want a refusal before any request, got err %v and %d requests", u, err, len(rt.reqs))
		}
	}
	for _, u := range []string{"http://localhost:18431", "http://127.0.0.1:18431", "http://[::1]:18431", "https://vulnpocalypse.example"} {
		rt := &recordRT{}
		c := Client{URL: u, Key: "vp_secret", HTTP: &http.Client{Transport: rt}, Retries: -1}
		if _, err := c.Send(context.Background(), Gzip([]byte(`{}`))); err != nil || len(rt.reqs) != 1 {
			t.Errorf("%s: want one request, got err %v and %d requests", u, err, len(rt.reqs))
		}
	}
}

// A-6: a 302/307/308 answer is an error; the report and the key are not
// posted to the redirect target.
func TestRedirectIsNotFollowed(t *testing.T) {
	hits := 0
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Write([]byte(`{"id":7}`))
	}))
	defer sink.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(sink.URL, "http://"))
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/collect", code)
		}))
		c := Client{URL: front.URL, Key: "vp_secret", Retries: -1}
		_, err := c.Send(context.Background(), Gzip([]byte(`{"report":"x"}`)))
		front.Close()
		if err == nil || !strings.Contains(err.Error(), "redirect") {
			t.Errorf("%d: want a redirect error, got %v", code, err)
		}
	}
	if hits != 0 {
		t.Fatalf("the redirect target got %d requests, want none", hits)
	}
}
