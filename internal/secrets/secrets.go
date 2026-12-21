// Package secrets mints the random values Squawk hands out (credentials,
// session and refresh tokens, ids) and gives their at-rest form. Every other
// package draws from here, so there is one place to read how much entropy a
// token carries and how it is stored.
package secrets

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Token returns 256 random bits as 43 unpadded base64url characters.
func Token() string { return B64(random(32)) }

// Base32 returns n lowercase base32 characters (5 random bits each), for ids
// that are read aloud or typed.
func Base32(n int) string {
	return strings.ToLower(b32.EncodeToString(random(n)))[:n]
}

// Hash is the at-rest form of any secret: hex SHA-256.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// B64 is unpadded base64url, the encoding of every token and key id here.
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random(n int) []byte {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(fmt.Sprintf("secrets: crypto/rand failed: %v", err))
	}
	return buf
}
