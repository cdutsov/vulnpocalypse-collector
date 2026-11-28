package upload

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The answers of POST /api/v1/reports are fixed in schema/examples; the app
// has the same test against its answer types (internal/web contract_test.go).
func TestUploadContract(t *testing.T) {
	b, err := os.ReadFile("../../../schema/examples/upload-answer.json")
	if err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	if r.ID != 12 || r.Server.ID != 5 || r.Server.Name != "web-1" || r.Server.UUID == "" ||
		r.URL != "https://vulnpocalypse.example/dashboard/servers/5" || len(r.Warn) != 1 {
		t.Errorf("answer read as %+v", r)
	}
	b, err = os.ReadFile("../../../schema/examples/upload-error.json")
	if err != nil {
		t.Fatal(err)
	}
	msg := oneLine(b)
	for _, want := range []string{"The report does not match the schema.", "/server/name: longer than 100 characters", "https://vulnpocalypse.example/docs/payload"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error line %q does not have %q", msg, want)
		}
	}
}
