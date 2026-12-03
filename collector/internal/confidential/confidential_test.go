package confidential

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"
)

func TestPythonEnvelopeAndSignature(t *testing.T) {
	// Produced with confidential-worker/protocol.py from deterministic inputs.
	var job Envelope
	err := json.Unmarshal([]byte(`{"data":"S64YHSbt5nqwpGez9Zss/W9kg/+LcZyx9baeMnqi","nonce":"AAECAwQFBgcICQoL","sender":"WGmv9FBUlzLLqu1eXfmzCm2jHLDldCutWtShp2jxpns="}`), &job)
	if err != nil {
		t.Fatal(err)
	}
	var private [32]byte
	for i := range private {
		private[i] = byte(i + 1)
	}
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Open(key, job, Inventory)
	if err != nil || string(plain) != "test inventory" {
		t.Fatalf("Python ciphertext: %q, %v", plain, err)
	}
	pub, _ := base64.StdEncoding.DecodeString("A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=")
	signature, _ := base64.StdEncoding.DecodeString("3EDiD1TrGfW+zcpidjIMidydJXAHcHZXwcexFQ+ON0u8kj915e2RFOFlRqUXWFeDgm1TL9ghATU96x+D8YUVDg==")
	res := Result{Findings: job, Signature: signature}
	if err := VerifyResult(ed25519.PublicKey(pub), job, res); err != nil {
		t.Fatal(err)
	}
	job.Data = slices.Clone(job.Data)
	job.Data[0] ^= 1
	if VerifyResult(pub, job, res) == nil {
		t.Fatal("accepted a substituted inventory")
	}
	if _, err := Open(key, job, Inventory); err == nil {
		t.Fatal("accepted tampered ciphertext")
	}
	box, err := Seal(key.PublicKey().Bytes(), plain, Findings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(key, box, Inventory); err == nil {
		t.Fatal("accepted a cross-purpose ciphertext")
	}
}

func TestProductionMilanPolicy(t *testing.T) {
	policy := &Policy{MinimumTCB: []int{4, 0, 0x1c, 213}, Mitigation: 0xc}
	if policy.RequireProduction() == nil {
		t.Fatal("accepted the pre-mitigation Servury report levels")
	}
	policy.MinimumTCB[2], policy.Mitigation = 0x1f, 0x7e0
	if err := policy.RequireProduction(); err != nil {
		t.Fatal(err)
	}
}

func TestAttestationPolicy(t *testing.T) {
	cert := func(id int64, ca bool, signer *ecdsa.PrivateKey, issuer *x509.Certificate, ext []pkix.Extension) (*ecdsa.PrivateKey, *x509.Certificate, string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(id),
			Subject:   pkix.Name{CommonName: "Test " + big.NewInt(id).String()},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
			ExtraExtensions: ext}
		if ca {
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		if issuer == nil {
			issuer, signer = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return key, c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	extension := func(value any, suffix ...int) pkix.Extension {
		body, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: append(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1}, suffix...), Value: body}
	}

	chip, measurement := bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, 48)
	minimum := []int{1, 2, 3, 4}
	rootKey, ark, arkPEM := cert(1, true, nil, nil, nil)
	askKey, ask, askPEM := cert(2, true, rootKey, ark, nil)
	signer, _, vcekPEM := cert(3, false, askKey, ask, []pkix.Extension{
		extension("Milan-B1", 2), extension(chip, 4), extension(1, 3, 1),
		extension(2, 3, 2), extension(3, 3, 3), extension(4, 3, 8),
	})
	raw, err := json.Marshal(Policy{Endpoint: "https://example.invalid", Measurement: hex.EncodeToString(measurement),
		MinimumTCB: minimum, Mitigation: 1, Recipient: make([]byte, 32), ARK: arkPEM, ASK: askPEM, VCEK: vcekPEM})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{1}, 32)
	e := Evidence{Report: make([]byte, reportSize), Key: bytes.Repeat([]byte{2}, 32), SigningKey: bytes.Repeat([]byte{3}, 32)}
	report := e.Report
	binary.LittleEndian.PutUint32(report, 5)
	binary.LittleEndian.PutUint64(report[8:], 0x30000)
	binary.LittleEndian.PutUint32(report[0x34:], 1)
	report[0x188], report[0x189], report[0x1f8], report[0x200] = 25, 1, 1, 1
	for _, off := range []int{0x38, 0x180, 0x1e0, 0x1f0} {
		copy(report[off:], []byte{1, 2, 0, 0, 0, 0, 3, 4})
	}
	copy(report[0x1a0:], chip)
	copy(report[0x90:], measurement)
	h := sha512.New()
	h.Write([]byte(domain + "attestation"))
	h.Write(nonce)
	h.Write(e.Key)
	h.Write(e.SigningKey)
	copy(report[0x50:], h.Sum(nil))
	digest := sha512.Sum384(report[:0x2a0])
	r, s, err := ecdsa.Sign(rand.Reader, signer, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	for i, value := range []*big.Int{r, s} {
		b := value.FillBytes(make([]byte, 48))
		slices.Reverse(b)
		copy(report[0x2a0+72*i:], b)
	}
	if err := p.Verify(nonce, e); err != nil {
		t.Fatal(err)
	}
	for _, off := range []int{8, 0x50, 0x90, 0x1a0, 0x186, 0x200, 0x2a0} {
		report[off] ^= 1
		if err := p.Verify(nonce, e); err == nil {
			t.Errorf("accepted changed evidence at %x", off)
		}
		report[off] ^= 1
	}
	nonce[0] ^= 1
	if p.Verify(nonce, e) == nil {
		t.Fatal("accepted stale attestation")
	}
}
