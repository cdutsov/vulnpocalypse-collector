package confidential

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

const reportSize = 1184

// Policy is installed locally. Endpoint responses supply evidence, never trust
// roots, firmware requirements or the key of the person receiving findings.
// The first worker uses Milan VCEK and an exact guest policy with debug and
// migration disabled. The installed certificate enrolls the chip and its
// issuer. Later certificates for that chip can come from AMD KDS.
type Policy struct {
	Endpoint    string `json:"endpoint"`
	Measurement string `json:"measurement"`
	Recipient   []byte `json:"recipient"`
	MinimumTCB  []int  `json:"minimum_tcb"` // bootloader, TEE, SNP, microcode
	Mitigation  uint64 `json:"minimum_mitigation_vector"`
	ARK         string `json:"ark_pem"`
	ASK         string `json:"ask_pem"`
	VCEK        string `json:"vcek_pem"`

	measurement []byte
	ark         *x509.Certificate
	ask         *x509.Certificate
	installed   endorsement
}

type endorsement struct {
	chip []byte
	key  *ecdsa.PublicKey
	tcb  [4]byte
}

type Evidence struct {
	Report     []byte `json:"report"`
	Key        []byte `json:"key"`
	SigningKey []byte `json:"signing_key"`
}

func certificate(body string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(body))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func ParsePolicy(data []byte) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	p.measurement, _ = hex.DecodeString(p.Measurement)
	if len(p.measurement) != 48 || !slices.ContainsFunc(p.measurement, func(b byte) bool { return b != 0 }) ||
		len(p.Recipient) != 32 || p.Endpoint == "" || len(p.MinimumTCB) != 4 || p.MinimumTCB[2] <= 0 {
		return nil, errors.New("policy needs a worker endpoint, boot measurement, recipient and firmware minimum")
	}
	for _, v := range p.MinimumTCB {
		if v < 0 || v > 255 {
			return nil, errors.New("invalid firmware patch level")
		}
	}
	var err error
	p.ark, err = certificate(p.ARK)
	if err != nil {
		return nil, fmt.Errorf("ARK: %w", err)
	}
	p.ask, err = certificate(p.ASK)
	if err != nil {
		return nil, fmt.Errorf("ASK: %w", err)
	}
	vcek, err := certificate(p.VCEK)
	if err != nil {
		return nil, fmt.Errorf("VCEK: %w", err)
	}
	p.installed, err = p.endorsement(vcek)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) endorsement(vcek *x509.Certificate) (endorsement, error) {
	var result endorsement
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(p.ark)
	intermediates.AddCert(p.ask)
	chains, err := vcek.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return result, fmt.Errorf("VCEK certificate chain: %w", err)
	}
	if !slices.ContainsFunc(chains, func(c []*x509.Certificate) bool { return len(c) == 3 && c[1].Equal(p.ask) }) {
		return result, errors.New("VCEK chain must include the installed ASK")
	}
	key, ok := vcek.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() || vcek.IsCA {
		return result, errors.New("invalid VCEK public key")
	}
	result.key = key
	product, err := parseExtension[string](vcek, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 2})
	if err != nil || len(product) < 6 || product[:6] != "Milan-" {
		return result, errors.New("policy requires a Milan VCEK")
	}
	chipOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
	result.chip, _ = parseExtension[[]byte](vcek, chipOID)
	if len(result.chip) != 64 {
		// Early Milan certificates use a raw HWID instead of an ASN.1 octet string.
		for _, ext := range vcek.Extensions {
			if ext.Id.Equal(chipOID) && len(ext.Value) == 64 {
				result.chip = ext.Value
			}
		}
	}
	if len(result.chip) != 64 {
		return result, errors.New("invalid VCEK chip ID")
	}
	for i, n := range [4]int{1, 2, 3, 8} {
		value, err := parseExtension[int](vcek, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, n})
		if err != nil || value < 0 || value > 255 {
			return result, errors.New("invalid VCEK patch level")
		}
		result.tcb[i] = byte(value)
	}
	return result, nil
}

func parseExtension[T any](c *x509.Certificate, oid asn1.ObjectIdentifier) (T, error) {
	var value T
	for _, ext := range c.Extensions {
		if ext.Id.Equal(oid) {
			rest, err := asn1.Unmarshal(ext.Value, &value)
			if err == nil && len(rest) == 0 {
				return value, nil
			}
			break
		}
	}
	return value, fmt.Errorf("invalid VCEK extension %s", oid)
}

// RequireProduction checks the firmware floor of the production worker. The
// installed policy also specifies the host-specific minimum bootloader, TEE
// and microcode levels.
//
// Interim floor (owner, 2026-12-05): the levels the Servury host reports, SNP
// 0x17 and mitigation vector 0x0c. The host lacks the fixes of AMD-SB-3037,
// AMD-SB-3038, AMD-SB-3054 and AMD-SB-3059. When the worker moves to a
// patched host, restore the Milan floor: SNP 0x1f and the mitigation bits 5
// to 10.
func (p *Policy) RequireProduction() error {
	const (
		minimumSNP         = 0x17
		mitigations uint64 = 0x0c
	)
	if len(p.MinimumTCB) != 4 || p.MinimumTCB[2] < minimumSNP ||
		p.MinimumTCB[0] == 0 || p.MinimumTCB[3] == 0 || p.Mitigation&mitigations != mitigations {
		return errors.New("attestation policy does not require the production firmware floor")
	}
	return nil
}

func (p *Policy) Verify(ctx context.Context, nonce []byte, e Evidence) error {
	return p.verify(ctx, nonce, e, fetchVCEK)
}

func (p *Policy) verify(ctx context.Context, nonce []byte, e Evidence, fetch func(context.Context, string) ([]byte, error)) error {
	r := e.Report
	if len(r) != reportSize || len(nonce) != 32 || len(e.Key) != 32 || len(e.SigningKey) != 32 || p.installed.key == nil {
		return errors.New("invalid attestation lengths")
	}
	if binary.LittleEndian.Uint32(r) != 5 || r[0x188] != 25 || r[0x189] != 1 ||
		binary.LittleEndian.Uint64(r[8:]) != 0x30000 || binary.LittleEndian.Uint32(r[0x30:]) != 0 ||
		binary.LittleEndian.Uint32(r[0x34:]) != 1 || binary.LittleEndian.Uint32(r[0x48:])&^uint32(1) != 0 {
		return errors.New("unexpected SNP report version, processor or guest policy")
	}
	if !bytes.Equal(r[0x90:0xc0], p.measurement) || !bytes.Equal(r[0x1a0:0x1e0], p.installed.chip) {
		return errors.New("unexpected worker measurement or chip")
	}
	var reported [4]byte
	for i, offset := range [4]int{0, 1, 6, 7} {
		reported[i] = r[0x180+offset]
		if reported[i] < p.installed.tcb[i] {
			return errors.New("reported firmware is older than the installed VCEK")
		}
		for _, base := range []int{0x38, 0x180, 0x1e0, 0x1f0} {
			if int(r[base+offset]) < p.MinimumTCB[i] {
				return errors.New("worker firmware is below the policy minimum")
			}
		}
	}
	for _, offset := range []int{0x1f8, 0x200} {
		if binary.LittleEndian.Uint64(r[offset:])&p.Mitigation != p.Mitigation {
			return errors.New("required firmware mitigations are missing")
		}
	}
	h := sha512.New()
	h.Write([]byte(domain + "attestation"))
	h.Write(nonce)
	h.Write(e.Key)
	h.Write(e.SigningKey)
	if !bytes.Equal(h.Sum(nil), r[0x50:0x90]) {
		return errors.New("attestation challenge or key differs")
	}
	key := p.installed.key
	if reported != p.installed.tcb {
		var err error
		key, err = p.refreshedSigningKey(ctx, reported, fetch)
		if err != nil {
			return err
		}
	}
	signed := sha512.Sum384(r[:0x2a0])
	if !ecdsa.Verify(key, signed[:], littleInt(r[0x2a0:0x2e8]), littleInt(r[0x2e8:0x330])) {
		return errors.New("invalid AMD report signature")
	}
	return nil
}

func littleInt(b []byte) *big.Int {
	b = slices.Clone(b)
	slices.Reverse(b)
	return new(big.Int).SetBytes(b)
}
