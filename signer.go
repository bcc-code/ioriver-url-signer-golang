package urlsigner

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

type Signer struct {
	privateKey    *rsa.PrivateKey
	encryptionKey string
	keys          KeyInfo
}

func NewSigner(privateKeyPEM []byte, encryptionKey string, keys KeyInfo) (*Signer, error) {
	block, _ := pem.Decode(privateKeyPEM)
	if block == nil {
		return nil, errors.New("urlsigner: failed to decode PEM block")
	}

	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("urlsigner: parse PKCS1: %w", err)
		}
		key = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("urlsigner: parse PKCS8: %w", err)
		}
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("urlsigner: PKCS8 key is not RSA")
		}
		key = rsaKey
	default:
		return nil, fmt.Errorf("urlsigner: unsupported PEM type %q", block.Type)
	}

	return &Signer{
		privateKey:    key,
		encryptionKey: encryptionKey,
		keys:          keys,
	}, nil
}

func (s *Signer) Sign(p Policy) (string, error) {
	parts := make([]string, 0, 3)

	if s.keys.CloudFrontKeyID != "" {
		part, err := s.signCloudFront(p)
		if err != nil {
			return "", fmt.Errorf("urlsigner: cloudfront: %w", err)
		}
		parts = append(parts, part)
	}
	if s.keys.FastlyKeyID != "" {
		part, err := s.signFastly(p)
		if err != nil {
			return "", fmt.Errorf("urlsigner: fastly: %w", err)
		}
		parts = append(parts, part)
	}
	if s.keys.AkamaiKeyID != "" {
		part, err := s.signAkamai(p)
		if err != nil {
			return "", fmt.Errorf("urlsigner: akamai: %w", err)
		}
		parts = append(parts, part)
	}

	return strings.Join(parts, "&"), nil
}

func (s *Signer) signRSAPKCS1v15SHA1(message []byte) ([]byte, error) {
	sum := sha1.Sum(message)
	return rsa.SignPKCS1v15(rand.Reader, s.privateKey, crypto.SHA1, sum[:])
}
