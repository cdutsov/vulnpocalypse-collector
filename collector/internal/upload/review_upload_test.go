package upload

// Phase 3 code review, finding A2 (log/review-code.md): a regression test.
// It uses a fake transport: no socket.

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fakeTransport struct {
	reqs []string
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.reqs = append(f.reqs, req.Method+" "+req.URL.String())
	if req.Method == http.MethodPost {
		h := http.Header{}
		h.Set("Location", "https://www.vulnpocalypse.invalid/api/v1/reports")
		return &http.Response{StatusCode: http.StatusMovedPermanently, Header: h, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	h := http.Header{}
	h.Set("Content-Type", "text/html")
	return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader("<!doctype html><title>Vulnpocalypse</title>")), Request: req}, nil
}

// A 301 or 302 on the POST makes the Go client follow with a GET and without
// the body; any 2xx answer then counts as sent, although the service never
// stored a report (the answer does not have an id). The collector prints
// "Sent to ...: report 0" and exits 0 every day.
func TestReviewRedirectCountsAsSent(t *testing.T) {
	ft := &fakeTransport{}
	c := Client{URL: "https://vulnpocalypse.invalid", Key: "vp_test", UserAgent: "test", HTTP: &http.Client{Transport: ft}}
	resp, err := c.Send(context.Background(), Gzip([]byte(`{"schema":"x"}`)))
	if err == nil {
		t.Errorf("Send returned success after %v; answer id %d: a report without an id in the answer was not stored", ft.reqs, resp.ID)
	}
}
