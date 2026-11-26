package nid

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// GeneratePKCE creates a CSPRNG code_verifier (256 bits, unpadded base64url)
// and its corresponding RFC 7636 S256 code_challenge.
func GeneratePKCE() (verifier string, challenge string, err error) {
	verifier, err = randomBase64URL(32)
	if err != nil {
		return "", "", err
	}

	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])
	return verifier, challenge, nil
}

// GenerateState creates a 256-bit cryptographically random OAuth state value.
func GenerateState() (string, error) {
	return randomBase64URL(32)
}

// GenerateNonce creates a 256-bit cryptographically random OIDC nonce value.
func GenerateNonce() (string, error) {
	return randomBase64URL(32)
}

func randomBase64URL(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
