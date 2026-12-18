package store

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// SessionMessagePrefix tags every session message. The card signs both the
// app_id and the session message with one key, so an app_id must never start
// with this tag. See zkID circom/SPEC.md, "Session message format".
const SessionMessagePrefix = "zkid-s:"

// sessionRandomBytes encode to 24 base64url characters, which with the tag
// gives the 31 bytes the circuit takes.
const sessionRandomBytes = 18

// NewSessionMessage returns a fresh 31-byte message for the card to sign.
// Every Store implementation must issue challenges in this format.
func NewSessionMessage() (string, error) {
	var b [sessionRandomBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate session message: %w", err)
	}
	return SessionMessagePrefix + base64.RawURLEncoding.EncodeToString(b[:]), nil
}
