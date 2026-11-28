package report

import (
	"os"
	"strings"
	"testing"
)

const schemaPath = "../../../schema/report-v1.schema.json"

func TestExampleIsValid(t *testing.T) {
	schema, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("../../../schema/examples/report-v1-small.json")
	if err != nil {
		t.Fatal(err)
	}
	errs, err := Validate(schema, doc)
	if err != nil || len(errs) > 0 {
		t.Fatalf("example: %v %v", err, errs)
	}
}

func TestValidatorFindsProblems(t *testing.T) {
	schema, _ := os.ReadFile(schemaPath)
	doc := `{"schema":"vulnpocalypse.report/v2","collector":{"version":"1","mode":"cloud"},
	 "server":{"id":"not-a-uuid","name":""},"collected_at":"yesterday",
	 "host":{"os":{"id":"debian"},"kernel":{"running":"6"},"arch":"amd64","uptime_seconds":-1},
	 "sboms":[{"kind":"host","target":"host","format":"spdx","sbom":{}}],
	 "checks":[{"id":"Bad-ID","status":"ok"}],
	 "listening":[{"proto":"tcp","address":"0.0.0.0","port":70000}]}`
	errs, err := Validate(schema, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(errs, "\n")
	for _, want := range []string{"$.schema: must be", "$.collector.mode:", "$.server.id: not a UUID", "$.server.name: shorter",
		"$.collected_at: not an RFC 3339", "$.host.os: missing version_id", "$.host.uptime_seconds: below",
		"$.sboms[0].format", "$.checks[0].id: does not match", "$.checks[0].status", "$.listening[0].port: above"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing problem %q in:\n%s", want, all)
		}
	}
}
