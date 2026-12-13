package pactum

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

const digestPrefix = "sha256:"

// CanonicalJSON encodes v into deterministic compact JSON bytes.
// All Pactum structures avoid floating-point numbers and sort slices and map
// keys canonically before serialization so identical semantic values always
// hash to the exact same digest.
func CanonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("canonical json marshal: %w", err)
	}
	return b, nil
}

// CanonicalDigest returns the "sha256:<64-lowercase-hex>" digest of v's
// canonical JSON representation.
func CanonicalDigest(v any) (string, error) {
	b, err := CanonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return digestPrefix + hex.EncodeToString(sum[:]), nil
}

// IsValidDigest reports whether s is a well-formed "sha256:<64-hex>" digest.
func IsValidDigest(s string) bool {
	if !strings.HasPrefix(s, digestPrefix) {
		return false
	}
	raw := strings.TrimPrefix(s, digestPrefix)
	if len(raw) != 64 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
