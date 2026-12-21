// Package watest is test support: a software authenticator that produces what
// a browser posts back from a WebAuthn ceremony. Only tests import it.
package watest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// Attestation builds the body a browser posts after
// navigator.credentials.create: a fresh ES256 credential with "none"
// attestation, user present and verified, answering the given challenge (the
// base64url string from the creation options) for rpID from origin.
func Attestation(t testing.TB, rpID, challenge, origin string) []byte {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	rp := sha256.Sum256([]byte(rpID))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(0x45)                                           // user present, user verified, attested credential data
	auth.Write([]byte{0, 0, 0, 0})                                 // sign count
	auth.Write(make([]byte, 16))                                   // aaguid
	_ = binary.Write(&auth, binary.BigEndian, uint16(len(credID))) //nolint:gosec // 16 bytes
	auth.Write(credID)
	auth.Write(cose)
	obj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": origin})
	body, _ := json.Marshal(map[string]any{
		"id": enc(credID), "rawId": enc(credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": enc(client), "attestationObject": enc(obj)},
	})
	return body
}
