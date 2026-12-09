package outbound

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var errPinMismatch = errors.New("certificate fingerprints do not match")

// ParsePin reads a certificate pin (hex SHA-256, colons allowed).
func ParsePin(s string) ([]byte, error) { return parsePin(s) }

// PinVerifier is the check a pinned node uses in place of the system trust check (see pinVerifier).
func PinVerifier(pin []byte, serverName string) func([][]byte, [][]*x509.Certificate) error {
	return pinVerifier(pin, serverName)
}

func parsePin(s string) ([]byte, error) {
	switch s {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized":
		// A browser name belongs to a different option (the TLS client fingerprint); say so rather than "bad hex".
		return nil, errors.New("fingerprint is a certificate pin, not a browser fingerprint")
	}
	b, err := hex.DecodeString(strings.TrimSpace(strings.ReplaceAll(s, ":", "")))
	if err != nil {
		return nil, fmt.Errorf("fingerprint is not hex: %w", err)
	}
	if len(b) != sha256.Size {
		return nil, errors.New("fingerprint must be a SHA-256 value")
	}
	return b, nil
}

// pinVerifier accepts a chain in which one certificate has the pinned SHA-256. A pin on the leaf is the whole check;
// a pin on an issuer makes that issuer the only root, and the leaf must verify to it for serverName.
func pinVerifier(pin []byte, serverName string) func([][]byte, [][]*x509.Certificate) error {
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		for i, r := range raw {
			sum := sha256.Sum256(r)
			if !bytes.Equal(sum[:], pin) {
				continue
			}
			if i == 0 {
				return nil
			}
			certs := make([]*x509.Certificate, i+1)
			for j := range certs {
				c, err := x509.ParseCertificate(raw[j])
				if err != nil {
					return err
				}
				certs[j] = c
			}
			opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), DNSName: serverName, CurrentTime: time.Now()}
			opts.Roots.AddCert(certs[i])
			for _, c := range certs[1:i] {
				opts.Intermediates.AddCert(c)
			}
			_, err := certs[0].Verify(opts)
			return err
		}
		return errPinMismatch
	}
}
