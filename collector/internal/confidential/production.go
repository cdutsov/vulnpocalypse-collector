package confidential

import (
	_ "embed"
	"encoding/json"
	"errors"
)

// productionPolicy is the attestation policy of the production worker without
// a recipient: its endpoint, boot measurement, firmware minimum and the AMD
// Milan endorsement chain of its chip. It is public data, built into the
// collector and the reader so that neither takes trust roots from the website.
//
//go:embed production-policy.json
var productionPolicy []byte

// ProductionPolicy is the built-in policy for findings encrypted to recipient,
// the 32-byte X25519 public findings key.
func ProductionPolicy(recipient []byte) (*Policy, error) {
	if len(recipient) != 32 {
		return nil, errors.New("the public findings key must be 32 bytes")
	}
	var fields map[string]any
	if err := json.Unmarshal(productionPolicy, &fields); err != nil {
		return nil, err
	}
	fields["recipient"] = recipient
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	p, err := ParsePolicy(data)
	if err != nil {
		return nil, err
	}
	return p, p.RequireProduction()
}
