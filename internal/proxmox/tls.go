package proxmox

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"labdeck/internal/config"
)

const maxCACertBytes = 1 << 20 // 1 MiB

func buildTLSConfig(cfg config.TLSConfig, logger *slog.Logger) (*tls.Config, error) {
	fingerprint := strings.TrimSpace(cfg.CertFingerprint)
	caPath := strings.TrimSpace(cfg.CACertPath)

	if fingerprint != "" && cfg.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: cannot combine cert_fingerprint with insecure_skip_verify", ErrInvalidInput)
	}

	// Case 1: SHA-256 leaf certificate fingerprint pinning.
	if fingerprint != "" {
		expected, err := NormalizeFingerprint(fingerprint)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- Standard CA verification bypassed; leaf cert SHA-256 is verified in VerifyConnection.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("%w: server presented no TLS certificates", ErrTLS)
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if subtle.ConstantTimeCompare(sum[:], expected) != 1 {
					return fmt.Errorf("%w: server certificate fingerprint does not match cert_fingerprint", ErrTLS)
				}
				return nil
			},
		}, nil
	}

	// Case 2: Custom CA certificate bundle.
	if caPath != "" {
		clean := filepath.Clean(caPath)
		root, err := os.OpenRoot(filepath.Dir(clean))
		if err != nil {
			return nil, fmt.Errorf("%w: open CA certificate directory: %v", ErrTLS, err)
		}
		defer func() {
			_ = root.Close()
		}()

		f, err := root.Open(filepath.Base(clean))
		if err != nil {
			return nil, fmt.Errorf("%w: open CA certificate file: %v", ErrTLS, err)
		}
		defer func() {
			_ = f.Close()
		}()

		pemBytes, err := io.ReadAll(io.LimitReader(f, maxCACertBytes+1))
		if err != nil {
			return nil, fmt.Errorf("%w: read CA certificate file: %v", ErrTLS, err)
		}
		if int64(len(pemBytes)) > maxCACertBytes {
			return nil, fmt.Errorf("%w: CA certificate file exceeds %d bytes", ErrInvalidInput, maxCACertBytes)
		}

		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("%w: no valid certificates found in CA bundle", ErrTLS)
		}

		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            pool,
			InsecureSkipVerify: false,
		}, nil
	}

	// Case 3: Explicit opt-in to skip TLS certificate verification.
	if cfg.InsecureSkipVerify {
		if logger != nil {
			logger.Warn("TLS certificate verification for Proxmox is DISABLED (insecure_skip_verify=true)")
		}
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- Explicit user opt-in via insecure_skip_verify=true, logged as WARN.
		}, nil
	}

	// Case 4: Default strict system root verification.
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	}, nil
}
