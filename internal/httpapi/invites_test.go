package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// noneAttestation is what a browser posts after navigator.credentials.create:
// a fresh ES256 credential, "none" attestation, user present and verified.
func noneAttestation(t *testing.T, options any, origin string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	pk := options.(map[string]any)["publicKey"].(map[string]any)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x, y := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	rp := sha256.Sum256([]byte(pk["rp"].(map[string]any)["id"].(string)))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(0x45)
	auth.Write(make([]byte, 4+16))
	_ = binary.Write(&auth, binary.BigEndian, uint16(len(credID)))
	auth.Write(credID)
	auth.Write(cose)
	obj, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth.Bytes()})
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": pk["challenge"], "origin": origin})
	body, _ := json.Marshal(map[string]any{
		"id": enc(credID), "rawId": enc(credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": enc(client), "attestationObject": enc(obj)},
	})
	return string(body)
}

// TestPasskeyInviteHTTP: on an invite-only pool the product mints a link for a
// username, the holder registers a passkey from it and comes out signed in,
// with a token that names the username.
func TestPasskeyInviteHTTP(t *testing.T) {
	ts, _ := newServerWithStore(t, "https://auth.test")
	admin := "Bearer " + adminToken
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	_, svc := do(t, "POST", ts.URL+"/admin/services", admin, "application/json", `{"name":"League","slug":"league"}`)
	id := svc["id"].(string)
	do(t, "PUT", ts.URL+"/admin/services/"+id+"/permissions", admin, "application/json", `{"scopes":["admin","play"],"roles":{"owner":["admin"],"player":["play"]}}`)
	do(t, "POST", ts.URL+"/admin/services/"+id+"/resources", admin, "application/json", `{"resource":"https://league.test/api"}`)
	do(t, "PUT", ts.URL+"/admin/services/"+id+"/login", admin, "application/json", `{"login_url":"https://league.test/login","rp_id":"league.test","origins":["https://league.test"],"default_roles":["player"]}`)
	_, cred := do(t, "POST", ts.URL+"/admin/services/"+id+"/credentials", admin, "", "")
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {cred["credential"].(string)}}
	_, tk := do(t, "POST", ts.URL+"/v1/token", "", "application/x-www-form-urlencoded", form.Encode())
	svcTok := "Bearer " + tk["access_token"].(string)

	// The pool is closed to the app's ordinary sign-up, and invites need the service token.
	if code, body := do(t, "POST", ts.URL+"/v1/users", svcTok, "application/json", `{"email":"x@x.test"}`); code != 403 || body["error"] != "signup_closed" {
		t.Fatalf("closed pool sign-up: %d %v", code, body)
	}
	if code, _ := do(t, "POST", ts.URL+"/v1/passkey-invites", "", "application/json", `{"username":"team-14"}`); code != 401 {
		t.Fatalf("mint without a token: %d", code)
	}
	for _, bad := range []string{`{"username":""}`, `{"username":"team-14","ttl_seconds":10}`, `{"username":"team-14","ttl_seconds":-1}`, `{"username":"team-14","roles":["boss"]}`} {
		if code, body := do(t, "POST", ts.URL+"/v1/passkey-invites", svcTok, "application/json", bad); code != 400 || body["error"] != "invalid_request" {
			t.Fatalf("mint %s: %d %v", bad, code, body)
		}
	}
	code, inv := do(t, "POST", ts.URL+"/v1/passkey-invites", svcTok, "application/json", `{"username":"team-14","name":"Kaylee","ttl_seconds":3600}`)
	if code != 201 || !strings.HasPrefix(inv["token"].(string), "sqpi_") || !strings.HasPrefix(inv["id"].(string), "pki_") {
		t.Fatalf("mint: %d %v", code, inv)
	}
	user := inv["user"].(map[string]any)
	if user["username"] != "team-14" || user["method"] != "passkey" || user["name"] != "Kaylee" {
		t.Fatalf("invited user: %v", user)
	}

	// The person opens the link: the app parks an authorization, then redeems against it.
	_, reg := do(t, "POST", ts.URL+"/oauth/register", "", "application/json", `{"client_name":"League","redirect_uris":["https://league.test/cb"],"token_endpoint_auth_method":"none"}`)
	clientID := reg["client_id"].(string)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {clientID}, "redirect_uri": {"https://league.test/cb"}, "response_type": {"code"}, "state": {"s1"},
		"resource": {"https://league.test/api"}, "scope": {"admin play"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	resp, _ := noRedirect.Get(ts.URL + "/oauth/authorize?" + q.Encode())
	_ = resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	lc := loc.Query().Get("login_challenge")

	if code, body := do(t, "POST", ts.URL+"/v1/passkey-invites/redeem", svcTok, "application/json", `{"token":"sqpi_nope","login_challenge":"`+lc+`"}`); code != 404 || body["error"] != "invite_rejected" {
		t.Fatalf("junk token: %d %v", code, body)
	}
	if code, _ := do(t, "POST", ts.URL+"/v1/passkey-invites/redeem", svcTok, "application/json", `{"token":"`+inv["token"].(string)+`","login_challenge":"nope"}`); code != 404 {
		t.Fatalf("unknown login_challenge: %d", code)
	}
	code, red := do(t, "POST", ts.URL+"/v1/passkey-invites/redeem", svcTok, "application/json", `{"token":"`+inv["token"].(string)+`","login_challenge":"`+lc+`"}`)
	if code != 200 || red["challenge_id"] == nil || red["user"].(map[string]any)["id"] != user["id"] {
		t.Fatalf("redeem: %d %v", code, red)
	}
	code, fin := do(t, "POST", ts.URL+"/v1/users/"+user["id"].(string)+"/passkeys/finish?challenge="+red["challenge_id"].(string)+"&name=Phone", svcTok,
		"application/json", noneAttestation(t, red["options"], "https://league.test"))
	if code != 201 || fin["redirect_to"] == nil {
		t.Fatalf("finish: %d %v", code, fin)
	}
	// The link is spent.
	if code, body := do(t, "POST", ts.URL+"/v1/passkey-invites/redeem", svcTok, "application/json", `{"token":"`+inv["token"].(string)+`"}`); code != 404 || body["error"] != "invite_rejected" {
		t.Fatalf("spent token: %d %v", code, body)
	}

	// The sign-in it completed yields a user token naming the username, with the player's scope only.
	cb, _ := url.Parse(fin["redirect_to"].(string))
	form = url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {cb.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {"https://league.test/cb"}}
	code, tok := do(t, "POST", ts.URL+"/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
	if code != 200 {
		t.Fatalf("token: %d %v", code, tok)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok["access_token"].(string), ".")[1])
	var claims map[string]any
	_ = json.Unmarshal(payload, &claims)
	if claims["sub"] != "usr:"+user["id"].(string) || claims["preferred_username"] != "team-14" || claims["scope"] != "play" || claims["aud"] != id {
		t.Fatalf("claims: %v", claims)
	}

	// Revocation.
	_, inv2 := do(t, "POST", ts.URL+"/v1/passkey-invites", svcTok, "application/json", `{"username":"team-14"}`)
	if inv2["user"].(map[string]any)["id"] != user["id"] {
		t.Fatalf("re-invite reaches the same account: %v", inv2)
	}
	if code, _ := do(t, "DELETE", ts.URL+"/v1/passkey-invites/"+inv2["id"].(string), svcTok, "", ""); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code, body := do(t, "DELETE", ts.URL+"/v1/passkey-invites/"+inv2["id"].(string), svcTok, "", ""); code != 404 || body["error"] != "invite_rejected" {
		t.Fatalf("revoke twice: %d %v", code, body)
	}
	if code, _ := do(t, "POST", ts.URL+"/v1/passkey-invites/redeem", svcTok, "application/json", `{"token":"`+inv2["token"].(string)+`"}`); code != 404 {
		t.Fatalf("revoked token: %d", code)
	}
}
