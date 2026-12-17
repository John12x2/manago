// Package auth implements LabDeck's single-admin password hashing, sessions, CSRF protection, and login rate limiting.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	// DefaultArgonMemoryKiB is the default Argon2id memory parameter in KiB (19 MiB).
	DefaultArgonMemoryKiB uint32 = 19456
	// DefaultArgonTime is the default Argon2id iteration count.
	DefaultArgonTime uint32 = 2
	// DefaultArgonThreads is the default Argon2id parallelism factor.
	DefaultArgonThreads uint8 = 1
	// DefaultSaltLen is the default random salt length in bytes.
	DefaultSaltLen = 16
	// DefaultKeyLen is the default derived key length in bytes.
	DefaultKeyLen uint32 = 32

	// MinPasswordLen is the minimum accepted password length in bytes.
	MinPasswordLen = 10
	// MaxPasswordLen is the maximum accepted password length in bytes.
	MaxPasswordLen = 128

	minArgonMemoryKiB = 8192
	maxArgonMemoryKiB = 262144
	minArgonTime      = 1
	maxArgonTime      = 10
	minArgonThreads   = 1
	maxArgonThreads   = 8
	minSaltLen        = 16
	maxSaltLen        = 64
	minKeyLen         = 16
	maxKeyLen         = 64
)

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

var (
	dummyHashOnce sync.Once
	dummyHashVal  string
)

func getDummyHash() string {
	dummyHashOnce.Do(func() {
		var buf [32]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return
		}
		h, err := HashPassword(base64.RawURLEncoding.EncodeToString(buf[:]))
		if err == nil {
			dummyHashVal = h
		}
	})
	return dummyHashVal
}

// HashPassword hashes password using Argon2id with a random 16-byte salt and returns a PHC-encoded string.
func HashPassword(password string) (string, error) {
	if len(password) < MinPasswordLen {
		return "", fmt.Errorf("password must be at least %d bytes", MinPasswordLen)
	}
	if len(password) > MaxPasswordLen {
		return "", fmt.Errorf("password must not exceed %d bytes", MaxPasswordLen)
	}

	salt := make([]byte, DefaultSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	hash := argon2.IDKey(
		[]byte(password),
		salt,
		DefaultArgonTime,
		DefaultArgonMemoryKiB,
		DefaultArgonThreads,
		DefaultKeyLen,
	)

	encoded := fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		DefaultArgonMemoryKiB,
		DefaultArgonTime,
		DefaultArgonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
	return encoded, nil
}

// ValidatePasswordHashFormat parses and validates a PHC-encoded Argon2id hash string without executing the KDF.
func ValidatePasswordHashFormat(encoded string) error {
	_, _, _, err := parseArgon2idHash(encoded)
	return err
}

// VerifyPassword verifies password against a PHC-encoded Argon2id hash in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	if len(password) == 0 || len(password) > MaxPasswordLen {
		return false, nil
	}

	params, salt, expectedHash, err := parseArgon2idHash(encoded)
	if err != nil {
		return false, err
	}

	hashLen := len(expectedHash)
	if hashLen < minKeyLen || hashLen > maxKeyLen {
		return false, fmt.Errorf("invalid key length %d", hashLen)
	}

	derived := argon2.IDKey(
		[]byte(password),
		salt,
		params.time,
		params.memory,
		params.threads,
		uint32(hashLen),
	)
	return subtle.ConstantTimeCompare(derived, expectedHash) == 1, nil
}

// VerifyCredentials checks username and password in constant time, always running Argon2id even on username mismatch.
func VerifyCredentials(givenUser, givenPass, expectedUser, expectedHash string) bool {
	userOK := expectedUser != "" && subtle.ConstantTimeCompare([]byte(givenUser), []byte(expectedUser)) == 1
	validTarget := userOK && expectedHash != ""

	targetHash := expectedHash
	if !validTarget {
		targetHash = getDummyHash()
	}

	passOK, err := VerifyPassword(givenPass, targetHash)
	if err != nil {
		return false
	}
	return validTarget && passOK
}

func parseArgon2idHash(encoded string) (argonParams, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return argonParams{}, nil, nil, errors.New("invalid argon2id PHC format")
	}

	if parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return argonParams{}, nil, nil, fmt.Errorf("unsupported argon2 version %q", parts[2])
	}

	paramParts := strings.Split(parts[3], ",")
	if len(paramParts) != 3 {
		return argonParams{}, nil, nil, errors.New("invalid argon2id parameter block")
	}

	mRaw, ok := strings.CutPrefix(paramParts[0], "m=")
	if !ok {
		return argonParams{}, nil, nil, errors.New("missing argon2id memory parameter")
	}
	tRaw, ok := strings.CutPrefix(paramParts[1], "t=")
	if !ok {
		return argonParams{}, nil, nil, errors.New("missing argon2id time parameter")
	}
	pRaw, ok := strings.CutPrefix(paramParts[2], "p=")
	if !ok {
		return argonParams{}, nil, nil, errors.New("missing argon2id parallelism parameter")
	}

	mVal, err := strconv.ParseUint(mRaw, 10, 32)
	if err != nil || mVal < minArgonMemoryKiB || mVal > maxArgonMemoryKiB {
		return argonParams{}, nil, nil, errors.New("argon2id memory out of allowed range")
	}
	tVal, err := strconv.ParseUint(tRaw, 10, 32)
	if err != nil || tVal < minArgonTime || tVal > maxArgonTime {
		return argonParams{}, nil, nil, errors.New("argon2id time out of allowed range")
	}
	pVal, err := strconv.ParseUint(pRaw, 10, 32)
	if err != nil || pVal < minArgonThreads || pVal > maxArgonThreads {
		return argonParams{}, nil, nil, errors.New("argon2id parallelism out of allowed range")
	}

	if parts[4] == "" || parts[5] == "" {
		return argonParams{}, nil, nil, errors.New("empty argon2id salt or hash")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("decode argon2id salt: %w", err)
	}
	if len(salt) < minSaltLen || len(salt) > maxSaltLen {
		return argonParams{}, nil, nil, fmt.Errorf("argon2id salt length %d out of range [%d, %d]", len(salt), minSaltLen, maxSaltLen)
	}

	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return argonParams{}, nil, nil, fmt.Errorf("decode argon2id hash: %w", err)
	}
	if len(hash) < minKeyLen || len(hash) > maxKeyLen {
		return argonParams{}, nil, nil, fmt.Errorf("argon2id hash length %d out of range [%d, %d]", len(hash), minKeyLen, maxKeyLen)
	}

	return argonParams{
		memory:  uint32(mVal),
		time:    uint32(tVal),
		threads: uint8(pVal),
	}, salt, hash, nil
}
