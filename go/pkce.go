package nid

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// GeneratePKCE creates a secure random code_verifier and its corresponding S256 code_challenge.
func GeneratePKCE() (verifier string, challenge string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	// PKCE verifier must be unpadded base64url
	verifier = base64.RawURLEncoding.EncodeToString(b)
	
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])
	
	return verifier, challenge, nil
}
