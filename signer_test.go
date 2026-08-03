package urlsigner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func newTestSigner(t *testing.T, keys KeyInfo) *Signer {
	t.Helper()
	pem, err := os.ReadFile(filepath.Join("testdata", "private_key.pem"))
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	signer, err := NewSigner(pem, "abcdef1234", keys)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return signer
}

// TestSign_FullPolicy mirrors tests/test_url_signer.py: all three providers
// configured, condition has start_time + end_time + ip_addresses. Asserts
// byte-exact equality against the Python expected output, except that the
// FS-Policy / FS-Signature base64 is unpadded here — see signFastly.
func TestSign_FullPolicy(t *testing.T) {
	const expected = "Policy=eyJTdGF0ZW1lbnQiOlt7IlJlc291cmNlIjoiaHR0cHM6Ly93d3cuZXhhbXBsZS5jb20vc3RyZWFtcy8qIiwiQ29uZGl0aW9uIjp7IkRhdGVMZXNzVGhhbiI6eyJBV1M6RXBvY2hUaW1lIjoxMjM1MDAwfSwiRGF0ZUdyZWF0ZXJUaGFuIjp7IkFXUzpFcG9jaFRpbWUiOjEyMzQwMDB9LCJJcEFkZHJlc3MiOnsiQVdTOlNvdXJjZUlwIjoiMTkyLjAuMi4wLzI0In19fV19&Signature=ZcV5KvY27PJl4uefiDVWaFIGSFTLNLgMWyzj40lDejorggJAh0sq6L55Nb2MwETZGUNXDxdpby0uHmP~eOFWB6UJyh1AMKaQxMlFKyWXLS-3GJfnukNtcR6YgPf7k43hapbiylqwitpcojAQhGzrtbRM~QzU2s9exDoR7TTNx4WH77yVkW~1fb3QQQ7d5IiMfeTi7oKlnH1TgRD0zKVHsxDSaUkC9Tp2SLNsQqbbACrFwdK-qb6c9IKxSH70VSpEw0Atx3UuPyNpU8hBVxpEOQyiHCPTpDiNdcSkcL5dMDu86SmqvG8arP2SJ3Cr6q1oyLYby4ce1EtHPxMCnOrzwA__&Key-Pair-Id=1234&FS-Policy=cmVzb3VyY2VzPWh0dHBzJTNBJTJGJTJGd3d3LmV4YW1wbGUuY29tJTJGc3RyZWFtcyUyRiUyQSZzdGFydF90aW1lPTEyMzQwMDAmZW5kX3RpbWU9MTIzNTAwMCZpcF9hZGRyZXNzZXM9MTkyLjAuMi4wJTJGMjQ&FS-Signature=ED+iPaYgX+tMP/WJrlzAOOOhMZMMOInJWvHGBk3AGPWFl+n5AaUDQiHq3uSZOvM4JreRvOVadj+teyQzdrs8LubyCDFUmHOysgyLaT9CfjHVSinjVKuoPUdTKFgLZbO5nHu0M7Ryq6Mfj3l4yXiNnAv+ekUDyW4Xw+PXe5BWLX+Udwow2HCDqQiUFqrrnR36Ohm2+Z20JkeTrp1yRWLDHRxOPRveFk+4vGSTatkb3km+laO2PdS+ylQ21g4SFAWtYFM5JVMaqQ+jwP2evLywq1/9QwPg+K68FcQVabD6iEBF/tbYBKOoIoTA7/P3DmG0cMAODia3V0GE+4fRhuhGFw&FS-Key-Id=5678&AK-Signature-token-123=ip=192.0.2.0/24~st=1234000~exp=1235000~acl=https://www.example.com/streams/*~hmac=c38b21ed965fc6e4d774fd576512d5f6516193937a7d2c29cc8728b55c918a4b"

	signer := newTestSigner(t, KeyInfo{
		CloudFrontKeyID: "1234",
		FastlyKeyID:     "5678",
		AkamaiKeyID:     "token-123",
	})

	start := int64(1234000)
	ip := "192.0.2.0/24"
	got, err := signer.Sign(Policy{
		Resources: "https://www.example.com/streams/*",
		Condition: Condition{
			EndTime:     1235000,
			StartTime:   &start,
			IPAddresses: &ip,
		},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if got != expected {
		t.Errorf("signature mismatch\n got: %s\nwant: %s", got, expected)
	}
}

// TestSign_BasicPolicy mirrors tests/test_basic_policy.py: only CloudFront +
// Fastly configured (no Akamai), condition has only end_time. Asserts
// byte-exact equality, modulo the unpadded FS-* base64 — see signFastly.
func TestSign_BasicPolicy(t *testing.T) {
	const expected = "Policy=eyJTdGF0ZW1lbnQiOlt7IlJlc291cmNlIjoiaHR0cHM6Ly93d3cuZXhhbXBsZS5jb20vKiIsIkNvbmRpdGlvbiI6eyJEYXRlTGVzc1RoYW4iOnsiQVdTOkVwb2NoVGltZSI6MzMxMzUyNjQwMH19fV19&Signature=wIFQbHL799IFPGSsf-etyXdOyAbl51sWE7Ab41petBrGJoj63vwKSuYp-vJUx9bjp3nRGgz-OkHDctp4pWgm4kW~ZaO6fZlnQWKnGuIWO4~ZTqXAbMbqnYHzvaiZSGZj0Ub6WER8jLC5sh7pl~7OXPMiBPots0EZM-8d8uyhQ4BNThUqOI5-fnE1~hxFPGvtqfNGu8xedygCZfrQZM6lEuf3B78Pex~9boBRxZ-vB~FYlp6tbGedpozPT0rgHOoOT6xpTzo0eJJPvjgBKoB5Hn5XZif4H6bwtZhtzW84MVjKgtjs-nFko8nUR5wsn~0iFt4K5YvMBY2iGnffEH8~qg__&Key-Pair-Id=1234&FS-Policy=cmVzb3VyY2VzPWh0dHBzJTNBJTJGJTJGd3d3LmV4YW1wbGUuY29tJTJGJTJBJmVuZF90aW1lPTMzMTM1MjY0MDA&FS-Signature=Lh9LYj83zoX0fNH48eBmgciFsAQ7mDIZgDUfxgxfpPu8ZxDaocENvMMeHHMCEGjtzBnwm2+ESwHdW+4musaAcHKnqkylk7eGA2mPG1x9j9+pGMNg9ZpMaYl+dlZf3o2kjDCXdBgQsmPKvDYni4vT1PWH/5DRREqOTNQ5QVUIKzy6X+nXLzUlte75iqnlXyeZ3WPr/PWmIe3lQs/kKRIkMOjGOYJfFu3nKpdue0KRqOISr55ioaqi+B7+YGND05ko1frs1yq4eHECULZkbTaYpI9EqfGxbqlGL4V9FDZw/J23lO7tNjiaggO+yECo+Ozv8e/vRZ2s4D4KelNll5uOdA&FS-Key-Id=5678"

	signer := newTestSigner(t, KeyInfo{
		CloudFrontKeyID: "1234",
		FastlyKeyID:     "5678",
	})

	got, err := signer.Sign(Policy{
		Resources: "https://www.example.com/*",
		Condition: Condition{
			EndTime: 3313526400,
		},
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if got != expected {
		t.Errorf("signature mismatch\n got: %s\nwant: %s", got, expected)
	}
}

func TestNewSigner_Errors(t *testing.T) {
	cases := []struct {
		name string
		pem  []byte
	}{
		{
			name: "no PEM block",
			pem:  []byte("not a pem file"),
		},
		{
			name: "unsupported PEM type",
			pem: pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: []byte("doesn't matter"),
			}),
		},
		{
			name: "malformed PKCS1 RSA body",
			pem: pem.EncodeToMemory(&pem.Block{
				Type:  "RSA PRIVATE KEY",
				Bytes: []byte("not asn.1"),
			}),
		},
		{
			name: "malformed PKCS8 body",
			pem: pem.EncodeToMemory(&pem.Block{
				Type:  "PRIVATE KEY",
				Bytes: []byte("not asn.1"),
			}),
		},
		{
			name: "PKCS8 with non-RSA key",
			pem:  newECPrivateKeyPEM(t),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewSigner(tc.pem, "abcdef1234", KeyInfo{}); err == nil {
				t.Fatal("expected error, got nil")
			}
		})
	}
}

func TestSign_AkamaiNonHexEncryptionKey(t *testing.T) {
	signer := newTestSignerWithKey(t, "not-hex!", KeyInfo{AkamaiKeyID: "tok"})
	if _, err := signer.Sign(Policy{
		Resources: "https://example.com/*",
		Condition: Condition{EndTime: 1},
	}); err == nil {
		t.Fatal("expected error from non-hex encryption key, got nil")
	}
}

func newTestSignerWithKey(t *testing.T, encryptionKey string, keys KeyInfo) *Signer {
	t.Helper()
	pemBytes, err := os.ReadFile(filepath.Join("testdata", "private_key.pem"))
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	signer, err := NewSigner(pemBytes, encryptionKey, keys)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return signer
}

func newECPrivateKeyPEM(t *testing.T) []byte {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal PKCS8: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
