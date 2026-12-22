package httpapi

// End-to-end sign-ins. Every other test in this package stops at the edge of
// a passkey sign-in: it posts junk to the finish endpoint, or inserts a
// session row by hand. These tests carry a software authenticator that keeps
// the private key of the passkey it registered, so it can answer the
// assertion too, and they drive the real handlers from "register" to "a
// cookie the console accepts" and "a token the verifier accepts".
//
// The file is self-contained on purpose (it does not import internal/watest):
// it has to compile unchanged on a tree from before that package existed, so
// the same tests can be run on both sides of a refactor.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/nathanblatter/squawk/internal/store"
)

const (
	e2eIssuer = "https://auth.test"
	// e2eOwnerRP is owner.RPIDFor("auth.test"): a two-label host is its own RP ID.
	e2eOwnerRP = "auth.test"
)

var e2eB64 = base64.RawURLEncoding

// ── the authenticator ──────────────────────────────────────────────────────

// e2ePasskey is one credential on a software authenticator: what a phone
// keeps after navigator.credentials.create, and uses again in
// navigator.credentials.get.
type e2ePasskey struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte // user.id from the creation options (discoverable credential)
	signCount  uint32
}

// e2eRegister answers creation options the way a browser does: a fresh ES256
// credential, "none" attestation, user present and verified. It returns the
// passkey (with its private key) and the body to post to the finish endpoint.
func e2eRegister(t *testing.T, options any, origin string) (*e2ePasskey, string) {
	t.Helper()
	pk := options.(map[string]any)["publicKey"].(map[string]any)
	handle, err := e2eB64.DecodeString(pk["user"].(map[string]any)["id"].(string))
	if err != nil {
		t.Fatalf("user.id in creation options: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &e2ePasskey{key: key, credID: make([]byte, 16), userHandle: handle}
	_, _ = rand.Read(p.credID)
	x, y := key.X.FillBytes(make([]byte, 32)), key.Y.FillBytes(make([]byte, 32))
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(pk["rp"].(map[string]any)["id"].(string)))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(0x45)           // user present, user verified, attested credential data
	auth.Write([]byte{0, 0, 0, 0}) // sign count
	auth.Write(make([]byte, 16))   // aaguid
	_ = binary.Write(&auth, binary.BigEndian, uint16(len(p.credID)))
	auth.Write(p.credID)
	auth.Write(cose)
	obj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": pk["challenge"], "origin": origin})
	body, _ := json.Marshal(map[string]any{
		"id": e2eB64.EncodeToString(p.credID), "rawId": e2eB64.EncodeToString(p.credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": e2eB64.EncodeToString(client), "attestationObject": e2eB64.EncodeToString(obj)},
	})
	return p, string(body)
}

// e2eAssertion is everything that goes into one answer to
// navigator.credentials.get. assert fills it honestly; a test passes a tamper
// function to change exactly one thing.
type e2eAssertion struct {
	Key        *ecdsa.PrivateKey
	CredID     []byte
	UserHandle []byte
	RPID       string
	Flags      byte
	SignCount  uint32
	Type       string
	Challenge  string
	Origin     string
}

// assert answers request options with this passkey: authenticatorData
// (rpIdHash, flags UP|UV, the next sign count), clientDataJSON, and an ES256
// signature over authenticatorData || SHA-256(clientDataJSON). The result is
// the body a browser posts to the finish endpoint.
func (p *e2ePasskey) assert(t *testing.T, options any, origin string, tamper ...func(*e2eAssertion)) string {
	t.Helper()
	pk := options.(map[string]any)["publicKey"].(map[string]any)
	p.signCount++
	a := e2eAssertion{
		Key: p.key, CredID: p.credID, UserHandle: p.userHandle, RPID: pk["rpId"].(string),
		Flags: 0x05, SignCount: p.signCount, Type: "webauthn.get", Challenge: pk["challenge"].(string), Origin: origin,
	}
	for _, f := range tamper {
		f(&a)
	}
	rp := sha256.Sum256([]byte(a.RPID))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(a.Flags)
	_ = binary.Write(&auth, binary.BigEndian, a.SignCount)
	client, _ := json.Marshal(map[string]any{"type": a.Type, "challenge": a.Challenge, "origin": a.Origin})
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(auth.Bytes(), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.Key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": e2eB64.EncodeToString(a.CredID), "rawId": e2eB64.EncodeToString(a.CredID), "type": "public-key",
		"response": map[string]any{
			"authenticatorData": e2eB64.EncodeToString(auth.Bytes()), "clientDataJSON": e2eB64.EncodeToString(client),
			"signature": e2eB64.EncodeToString(sig), "userHandle": e2eB64.EncodeToString(a.UserHandle),
		},
	})
	return string(body)
}

// ── harness ────────────────────────────────────────────────────────────────

// e2eCall is one request with arbitrary headers; it returns the status, the
// decoded JSON body and the response headers (for Set-Cookie).
func e2eCall(t *testing.T, method, rawURL string, headers map[string]string, body string) (int, map[string]any, http.Header) {
	t.Helper()
	resp := doRaw(t, method, rawURL, headers, body)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s: non-json body (%d): %s", method, rawURL, resp.StatusCode, raw)
		}
	}
	return resp.StatusCode, out, resp.Header
}

var e2eRandom = regexp.MustCompile(`\b(usr:|svc:|(?:pk|cred|last4|client|family|authz|service)=)\S+`)

// e2eAudit lists the audit rows as "kind actor ip detail" with ids and tokens
// masked, so two runs (or two trees) can be compared line by line.
func e2eAudit(mem *store.Memory) []string {
	out := make([]string, 0, len(mem.Audit))
	for _, e := range mem.Audit {
		out = append(out, strings.TrimSpace(e2eRandom.ReplaceAllString(e.Kind+" actor="+e.Actor+" ip="+e.IP+" "+e.Detail, "$1*")))
	}
	return out
}

// e2eLogAudit prints the whole masked audit trail when the test ends (shown
// with -v): diffing that output between two trees compares every row written.
func e2eLogAudit(t *testing.T, mem *store.Memory) {
	t.Helper()
	t.Cleanup(func() { t.Logf("audit trail:\n  %s", strings.Join(e2eAudit(mem), "\n  ")) })
}

// e2eWantAudit checks the audit rows written since from, in order.
func e2eWantAudit(t *testing.T, mem *store.Memory, from int, want ...string) {
	t.Helper()
	got := e2eAudit(mem)[from:]
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit rows:\n got:\n  %s\n want:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func e2eSignCount(t *testing.T, data []byte) float64 {
	t.Helper()
	var c struct {
		Authenticator struct {
			SignCount float64 `json:"signCount"`
		} `json:"authenticator"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("stored credential: %v", err)
	}
	return c.Authenticator.SignCount
}

// e2eOwnerRegister registers an owner passkey in the console with the
// bootstrap token.
func e2eOwnerRegister(t *testing.T, ts *httptest.Server) *e2ePasskey {
	t.Helper()
	admin := "Bearer " + adminToken
	code, begin := do(t, "POST", ts.URL+"/admin/passkeys/begin", admin, "", "")
	if code != 200 {
		t.Fatalf("owner passkeys/begin: %d %v", code, begin)
	}
	if rp := begin["options"].(map[string]any)["publicKey"].(map[string]any)["rp"].(map[string]any)["id"]; rp != e2eOwnerRP {
		t.Fatalf("owner creation options rp.id = %v", rp)
	}
	key, body := e2eRegister(t, begin["options"], e2eIssuer)
	code, fin := do(t, "POST", ts.URL+"/admin/passkeys/finish?challenge="+url.QueryEscape(begin["challenge_id"].(string))+"&name=Laptop", admin, "application/json", body)
	if code != 201 || fin["id"] != e2eB64.EncodeToString(key.credID) || fin["name"] != "Laptop" {
		t.Fatalf("owner passkeys/finish: %d %v", code, fin)
	}
	return key
}

// e2eOwnerBegin starts a console sign-in and returns the challenge id and options.
func e2eOwnerBegin(t *testing.T, ts *httptest.Server) (string, any) {
	t.Helper()
	code, begin := do(t, "POST", ts.URL+"/admin/login/begin", "", "", "")
	if code != 200 {
		t.Fatalf("admin/login/begin: %d %v", code, begin)
	}
	pk := begin["options"].(map[string]any)["publicKey"].(map[string]any)
	if pk["rpId"] != e2eOwnerRP || pk["userVerification"] != "required" || pk["allowCredentials"] != nil {
		t.Fatalf("console request options: %v", pk)
	}
	return begin["challenge_id"].(string), begin["options"]
}

func e2eOwnerFinish(t *testing.T, ts *httptest.Server, challengeID, body string) (int, map[string]any, http.Header) {
	t.Helper()
	return e2eCall(t, "POST", ts.URL+"/admin/login/finish?challenge="+url.QueryEscape(challengeID), map[string]string{"Content-Type": "application/json"}, body)
}

// e2eOwnerLogin completes a console passkey sign-in and returns the session
// cookie's value.
func e2eOwnerLogin(t *testing.T, ts *httptest.Server, key *e2ePasskey) string {
	t.Helper()
	chID, opts := e2eOwnerBegin(t, ts)
	code, body, hdr := e2eOwnerFinish(t, ts, chID, key.assert(t, opts, e2eIssuer))
	if code != 200 || body["authenticated"] != true || body["method"] != "passkey" || body["expires_at"] == nil {
		t.Fatalf("admin/login/finish: %d %v", code, body)
	}
	c := e2eSessionCookie(t, hdr)
	if c == nil || c.Value == "" {
		t.Fatalf("admin/login/finish set no session cookie: %v", hdr)
	}
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/admin" {
		t.Fatalf("session cookie flags: %+v", c)
	}
	if left := time.Until(c.Expires); left < 59*time.Minute || left > 61*time.Minute {
		t.Fatalf("session cookie lifetime: %v", left)
	}
	return c.Value
}

func e2eSessionCookie(t *testing.T, hdr http.Header) *http.Cookie {
	t.Helper()
	for _, c := range (&http.Response{Header: hdr}).Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}

// e2eProduct is a service with a user pool, a service token for its backend
// and a first-party OAuth client: what a product has when it sends a browser
// to Squawk to sign in.
type e2eProduct struct {
	ts       *httptest.Server
	id       string
	svcTok   string
	clientID string
	verifier string
	origin   string
	mail     *captureMail
}

func e2eNewProduct(t *testing.T, ts *httptest.Server, slug string, openSignup bool) *e2eProduct {
	t.Helper()
	admin := "Bearer " + adminToken
	p := &e2eProduct{ts: ts, origin: "https://" + slug + ".test", verifier: strings.Repeat("v", 43), mail: &captureMail{}}
	lastServer.Users.Mail = p.mail
	code, svc := do(t, "POST", ts.URL+"/admin/services", admin, "application/json", `{"name":"`+slug+`","slug":"`+slug+`"}`)
	if code != 201 {
		t.Fatalf("create service: %d %v", code, svc)
	}
	p.id = svc["id"].(string)
	if code, body := do(t, "PUT", ts.URL+"/admin/services/"+p.id+"/permissions", admin, "application/json", `{"scopes":["read","write"],"roles":{"user":["read"],"editor":["read","write"]}}`); code != 200 {
		t.Fatalf("permissions: %d %v", code, body)
	}
	if code, body := do(t, "POST", ts.URL+"/admin/services/"+p.id+"/resources", admin, "application/json", `{"resource":"`+p.origin+`/api"}`); code != 200 {
		t.Fatalf("resource: %d %v", code, body)
	}
	login, _ := json.Marshal(map[string]any{"login_url": p.origin + "/login", "rp_id": slug + ".test", "origins": []string{p.origin}, "default_roles": []string{"user"}, "open_signup": openSignup})
	if code, body := do(t, "PUT", ts.URL+"/admin/services/"+p.id+"/login", admin, "application/json", string(login)); code != 200 {
		t.Fatalf("login config: %d %v", code, body)
	}
	code, cred := do(t, "POST", ts.URL+"/admin/services/"+p.id+"/credentials", admin, "", "")
	if code != 201 {
		t.Fatalf("mint credential: %d %v", code, cred)
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {p.id}, "client_secret": {cred["credential"].(string)}}
	code, tk := do(t, "POST", ts.URL+"/v1/token", "", "application/x-www-form-urlencoded", form.Encode())
	if code != 200 {
		t.Fatalf("service token: %d %v", code, tk)
	}
	p.svcTok = "Bearer " + tk["access_token"].(string)
	code, reg := do(t, "POST", ts.URL+"/oauth/register", "", "application/json", `{"client_name":"`+slug+` web","redirect_uris":["`+p.origin+`/cb"],"token_endpoint_auth_method":"none"}`)
	if code != 201 {
		t.Fatalf("register client: %d %v", code, reg)
	}
	p.clientID = reg["client_id"].(string)
	return p
}

var e2eNoRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// authorize sends the "browser" to /oauth/authorize and returns the
// login_challenge the product's login page receives.
func (p *e2eProduct) authorize(t *testing.T, scope string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(p.verifier))
	q := url.Values{"client_id": {p.clientID}, "redirect_uri": {p.origin + "/cb"}, "response_type": {"code"}, "state": {"s1"},
		"resource": {p.origin + "/api"}, "scope": {scope}, "code_challenge": {e2eB64.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	resp, err := e2eNoRedirect.Get(p.ts.URL + "/oauth/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	lc := loc.Query().Get("login_challenge")
	if resp.StatusCode != 302 || loc.Scheme+"://"+loc.Host != p.origin || loc.Path != "/login" || lc == "" {
		t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	return lc
}

func (p *e2eProduct) post(t *testing.T, path, body string) (int, map[string]any) {
	t.Helper()
	return do(t, "POST", p.ts.URL+path, p.svcTok, "application/json", body)
}

// begin starts a ceremony for a login_challenge on one of the
// /v1/login/*/begin endpoints.
func (p *e2eProduct) begin(t *testing.T, path, loginChallenge string) (string, any) {
	t.Helper()
	code, b := p.post(t, path, `{"login_challenge":"`+loginChallenge+`"}`)
	if code != 200 || b["challenge_id"] == nil || b["options"] == nil {
		t.Fatalf("%s: %d %v", path, code, b)
	}
	return b["challenge_id"].(string), b["options"]
}

func (p *e2eProduct) finish(t *testing.T, path, challengeID, body string) (int, map[string]any) {
	t.Helper()
	return p.post(t, path+"?challenge="+url.QueryEscape(challengeID), body)
}

// code pulls the authorization code out of a redirect_to and checks it goes
// back to the client's redirect URI with the state.
func (p *e2eProduct) code(t *testing.T, redirectTo any) string {
	t.Helper()
	s, _ := redirectTo.(string)
	cb, err := url.Parse(s)
	if err != nil || cb.Scheme+"://"+cb.Host+cb.Path != p.origin+"/cb" || cb.Query().Get("state") != "s1" || cb.Query().Get("code") == "" {
		t.Fatalf("redirect_to: %q", s)
	}
	return cb.Query().Get("code")
}

func (p *e2eProduct) exchange(t *testing.T, code, verifier string) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {p.clientID}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {p.origin + "/cb"}}
	return do(t, "POST", p.ts.URL+"/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
}

func (p *e2eProduct) refresh(t *testing.T, token any) (int, map[string]any) {
	t.Helper()
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {p.clientID}, "refresh_token": {token.(string)}}
	return do(t, "POST", p.ts.URL+"/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
}

// newUser signs a person up the way a product does: create the passkey
// account, prove the address with an emailed code, register a passkey.
func (p *e2eProduct) newUser(t *testing.T, email string) (string, *e2ePasskey) {
	t.Helper()
	id, key := p.newUnverifiedUser(t, email)
	code, vb := p.post(t, "/v1/users/"+id+"/email/verify/begin", "")
	if code != 200 || p.mail.to != email {
		t.Fatalf("email/verify/begin: %d %v to=%q", code, vb, p.mail.to)
	}
	if code, u := p.finish(t, "/v1/users/"+id+"/email/verify/finish", vb["challenge_id"].(string), `{"code":"`+p.mail.code(t)+`"}`); code != 200 || u["email_verified"] != true {
		t.Fatalf("email/verify/finish: %d %v", code, u)
	}
	return id, key
}

// newUnverifiedUser creates a passkey account and registers a passkey on it,
// leaving the address unproven.
func (p *e2eProduct) newUnverifiedUser(t *testing.T, email string) (string, *e2ePasskey) {
	t.Helper()
	code, u := p.post(t, "/v1/users", `{"email":"`+email+`","name":"`+email+`"}`)
	if code != 201 || u["method"] != "passkey" || u["email_verified"] != false {
		t.Fatalf("create user: %d %v", code, u)
	}
	id := u["id"].(string)
	code, begin := p.post(t, "/v1/users/"+id+"/passkeys/begin", "")
	if code != 200 {
		t.Fatalf("user passkeys/begin: %d %v", code, begin)
	}
	key, body := e2eRegister(t, begin["options"], p.origin)
	if string(key.userHandle) != id {
		t.Fatalf("user handle in creation options = %q, want the user id %q", key.userHandle, id)
	}
	code, fin := p.finish(t, "/v1/users/"+id+"/passkeys/finish", begin["challenge_id"].(string), body)
	if code != 201 || fin["id"] != e2eB64.EncodeToString(key.credID) || fin["user_id"] != id || fin["redirect_to"] != nil {
		t.Fatalf("user passkeys/finish: %d %v", code, fin)
	}
	return id, key
}

// passkeyLogin runs a complete passkey sign-in for the product and returns
// the finish response.
func (p *e2eProduct) passkeyLogin(t *testing.T, key *e2ePasskey, scope string) (int, map[string]any) {
	t.Helper()
	chID, opts := p.begin(t, "/v1/login/passkey/begin", p.authorize(t, scope))
	return p.finish(t, "/v1/login/passkey/finish", chID, key.assert(t, opts, p.origin))
}

func e2eRejected(t *testing.T, what string, code int, body map[string]any) {
	t.Helper()
	if code != 401 || body["error"] != "passkey_rejected" || body["redirect_to"] != nil {
		t.Fatalf("%s: got %d %v, want 401 passkey_rejected", what, code, body)
	}
}

// ── owner: register, sign in, use the console ──────────────────────────────

func TestE2EOwnerPasskeySignIn(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	ctx := context.Background()
	key := e2eOwnerRegister(t, ts)
	if code, body := do(t, "GET", ts.URL+"/admin/session", "", "", ""); code != 200 || body["setup_required"] != false || body["authenticated"] != false {
		t.Fatalf("session before sign-in: %d %v", code, body)
	}

	tok := e2eOwnerLogin(t, ts, key)
	cookie := map[string]string{"Cookie": sessionCookie + "=" + tok}

	// The cookie opens the console: a read, the session probe, a same-origin write.
	if code, body, _ := e2eCall(t, "GET", ts.URL+"/admin/services", cookie, ""); code != 200 {
		t.Fatalf("cookie on /admin/services: %d %v", code, body)
	}
	if code, body, _ := e2eCall(t, "GET", ts.URL+"/admin/session", cookie, ""); code != 200 || body["authenticated"] != true || body["method"] != "passkey" || body["fresh"] != true {
		t.Fatalf("session after sign-in: %d %v", code, body)
	}
	if code, body, _ := e2eCall(t, "GET", ts.URL+"/admin/passkeys", cookie, ""); code != 200 || len(body["passkeys"].([]any)) != 1 {
		t.Fatalf("passkeys: %d %v", code, body)
	}
	write := map[string]string{"Cookie": cookie["Cookie"], "Origin": e2eIssuer, "Content-Type": "application/json"}
	code, svc, _ := e2eCall(t, "POST", ts.URL+"/admin/services", write, `{"name":"Svc","slug":"svc"}`)
	if code != 201 {
		t.Fatalf("cookie write: %d %v", code, svc)
	}
	// A sign-in is a fresh assertion: minting a credential needs no step-up.
	if code, body, _ := e2eCall(t, "POST", ts.URL+"/admin/services/"+svc["id"].(string)+"/credentials", write, ""); code != 201 || body["credential"] == nil {
		t.Fatalf("mint right after sign-in: %d %v", code, body)
	}

	// What the sign-in left in the store: a session row under the hex SHA-256
	// of the cookie value, and the passkey's sign counter.
	sum := sha256.Sum256([]byte(tok))
	sess, err := mem.GetSession(ctx, hex.EncodeToString(sum[:]), time.Now())
	if err != nil || sess.Method != "passkey" || sess.IP != "127.0.0.1" || sess.VerifiedAt.IsZero() || sess.ExpiresAt.Sub(sess.CreatedAt) != time.Hour {
		t.Fatalf("session row: %+v %v", sess, err)
	}
	keys, _ := mem.ListPasskeys(ctx)
	if len(keys) != 1 || keys[0].ID != e2eB64.EncodeToString(key.credID) || e2eSignCount(t, keys[0].Data) != 1 {
		t.Fatalf("stored passkey after sign-in: %+v", keys)
	}
	e2eWantAudit(t, mem, 0,
		"passkey.register actor=owner ip=127.0.0.1 pk=* name=Laptop",
		"owner.login actor=owner ip=127.0.0.1 pk=*",
		"service.create actor=admin:passkey ip=127.0.0.1 slug=svc",
		"credential.mint actor=admin:passkey ip=127.0.0.1 cred=* last4=*",
	)

	// Step-up: a second assertion on the same session.
	mark := len(mem.Audit)
	code, su, _ := e2eCall(t, "POST", ts.URL+"/admin/step-up/begin", write, "")
	if code != 200 {
		t.Fatalf("step-up/begin: %d %v", code, su)
	}
	if code, body, _ := e2eCall(t, "POST", ts.URL+"/admin/step-up/finish?challenge="+url.QueryEscape(su["challenge_id"].(string)), write, key.assert(t, su["options"], e2eIssuer)); code != 200 || body["verified"] != true {
		t.Fatalf("step-up/finish: %d %v", code, body)
	}
	e2eWantAudit(t, mem, mark, "owner.stepup actor=owner ip=127.0.0.1 pk=*")
	if keys, _ = mem.ListPasskeys(ctx); e2eSignCount(t, keys[0].Data) != 2 {
		t.Fatalf("sign count after step-up: %v", e2eSignCount(t, keys[0].Data))
	}

	// A second sign-in gets its own session; logging out of one leaves the other.
	tok2 := e2eOwnerLogin(t, ts, key)
	if tok2 == tok {
		t.Fatal("two sign-ins share a session token")
	}
	if code, _, hdr := e2eCall(t, "POST", ts.URL+"/admin/logout", cookie, ""); code != 204 || e2eSessionCookie(t, hdr) == nil || e2eSessionCookie(t, hdr).Value != "" {
		t.Fatalf("logout: %d %v", code, hdr)
	}
	if code, _, _ := e2eCall(t, "GET", ts.URL+"/admin/services", cookie, ""); code != 401 {
		t.Fatalf("cookie after logout: %d", code)
	}
	cookie2 := map[string]string{"Cookie": sessionCookie + "=" + tok2, "Origin": e2eIssuer}
	if code, _, _ := e2eCall(t, "GET", ts.URL+"/admin/services", cookie2, ""); code != 200 {
		t.Fatalf("second session after first logout: %d", code)
	}
	// Log out everywhere kills it.
	if code, _, _ := e2eCall(t, "POST", ts.URL+"/admin/logout-everywhere", cookie2, ""); code != 204 {
		t.Fatalf("logout-everywhere: %d", code)
	}
	if code, _, _ := e2eCall(t, "GET", ts.URL+"/admin/services", cookie2, ""); code != 401 {
		t.Fatalf("cookie after logout-everywhere: %d", code)
	}
}

// Everything that must NOT open a console session. Each case changes one
// thing about an otherwise valid assertion.
func TestE2EOwnerPasskeySignInRejected(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	ctx := context.Background()
	key := e2eOwnerRegister(t, ts)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reject := func(what, challengeID, body string) {
		t.Helper()
		code, out, hdr := e2eOwnerFinish(t, ts, challengeID, body)
		e2eRejected(t, what, code, out)
		if e2eSessionCookie(t, hdr) != nil {
			t.Fatalf("%s: a rejected sign-in set a cookie", what)
		}
	}

	// Wrong challenge: the answer to ceremony B posted against ceremony A.
	chA, optsA := e2eOwnerBegin(t, ts)
	chB, optsB := e2eOwnerBegin(t, ts)
	forB := key.assert(t, optsB, e2eIssuer)
	reject("answer to another challenge", chA, forB)
	// The failed attempt consumed A: even the right answer is too late.
	reject("challenge reused after a failure", chA, key.assert(t, optsA, e2eIssuer, func(a *e2eAssertion) { a.SignCount = 1 }))
	// B is untouched and still signs in with the very same body.
	code, body, hdr := e2eOwnerFinish(t, ts, chB, forB)
	if code != 200 || e2eSessionCookie(t, hdr) == nil {
		t.Fatalf("sign-in after a failure on another challenge: %d %v", code, body)
	}
	// Replay: the consumed challenge with the body that just worked.
	reject("replayed assertion", chB, forB)
	reject("empty challenge id", "", forB)
	reject("unknown challenge id", "nope", forB)

	tampered := []struct {
		what string
		f    func(*e2eAssertion)
	}{
		{"signature from a different key", func(a *e2eAssertion) { a.Key = other }},
		{"unknown credential id", func(a *e2eAssertion) { a.CredID = []byte("0123456789abcdef") }},
		{"wrong user handle", func(a *e2eAssertion) { a.UserHandle = []byte("someone else") }},
		{"no user handle", func(a *e2eAssertion) { a.UserHandle = nil }},
		{"wrong origin", func(a *e2eAssertion) { a.Origin = "https://evil.test" }},
		{"wrong rp id", func(a *e2eAssertion) { a.RPID = "evil.test" }},
		{"registration client data", func(a *e2eAssertion) { a.Type = "webauthn.create" }},
		{"user not verified", func(a *e2eAssertion) { a.Flags = 0x01 }},
		{"user not present", func(a *e2eAssertion) { a.Flags = 0x04 }},
		{"sign counter not increased", func(a *e2eAssertion) { a.SignCount = 1 }},
		{"sign counter went backwards", func(a *e2eAssertion) { a.SignCount = 0 }},
	}
	for _, tc := range tampered {
		chID, opts := e2eOwnerBegin(t, ts)
		reject(tc.what, chID, key.assert(t, opts, e2eIssuer, tc.f))
	}
	// None of that moved the stored counter or opened a session.
	keys, _ := mem.ListPasskeys(ctx)
	if e2eSignCount(t, keys[0].Data) != 1 {
		t.Fatalf("sign count after rejected attempts: %v", e2eSignCount(t, keys[0].Data))
	}
	denied, logins := 0, 0
	for _, e := range mem.Audit {
		switch e.Kind {
		case "owner.login_denied":
			denied++
		case "owner.login":
			logins++
		}
	}
	// Challenge-row failures (reused, empty, unknown) are refused before the
	// assertion is looked at and are not audited.
	if logins != 1 || denied != 1+len(tampered) {
		t.Fatalf("audit: %d logins, %d denials, want 1 and %d\n  %s", logins, denied, 1+len(tampered), strings.Join(e2eAudit(mem), "\n  "))
	}
	// A counter that moves forward again is accepted.
	key.signCount = 40
	if e2eOwnerLogin(t, ts, key) == "" {
		t.Fatal("no session")
	}
	if keys, _ = mem.ListPasskeys(ctx); e2eSignCount(t, keys[0].Data) != 41 {
		t.Fatalf("sign count after a later sign-in: %v", e2eSignCount(t, keys[0].Data))
	}
}

// ── product user: register, sign in, get a token ───────────────────────────

func TestE2EUserPasskeySignIn(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	srv := lastServer
	ctx := context.Background()
	p := e2eNewProduct(t, ts, "finforge", true)
	uid, key := p.newUser(t, "alice@x.test")
	mark := len(mem.Audit)

	lc := p.authorize(t, "read write")
	chID, opts := p.begin(t, "/v1/login/passkey/begin", lc)
	pk := opts.(map[string]any)["publicKey"].(map[string]any)
	if pk["rpId"] != "finforge.test" || pk["userVerification"] != "required" || pk["allowCredentials"] != nil {
		t.Fatalf("request options: %v", pk)
	}
	code, fin := p.finish(t, "/v1/login/passkey/finish", chID, key.assert(t, opts, p.origin))
	if code != 200 {
		t.Fatalf("login/passkey/finish: %d %v", code, fin)
	}
	user := fin["user"].(map[string]any)
	if user["id"] != uid || user["email"] != "alice@x.test" || user["method"] != "passkey" || user["status"] != "active" {
		t.Fatalf("finish user: %v", user)
	}
	authCode := p.code(t, fin["redirect_to"])

	// The code is bound to the PKCE verifier and is single-use.
	if code, body := p.exchange(t, authCode, strings.Repeat("w", 43)); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("exchange with the wrong verifier: %d %v", code, body)
	}
	if code, body := p.exchange(t, authCode, p.verifier); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("code reused after a failed exchange: %d %v", code, body)
	}
	code, fin = p.passkeyLogin(t, key, "read write")
	if code != 200 {
		t.Fatalf("second sign-in: %d %v", code, fin)
	}
	code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier)
	// alice has the default role "user": of "read write" she is granted "read".
	if code != 200 || tk["token_type"] != "Bearer" || tk["scope"] != "read" || tk["refresh_token"] == nil || tk["expires_in"].(float64) != 3600 {
		t.Fatalf("exchange: %d %v", code, tk)
	}
	claims, err := srv.Core.VerifyToken(tk["access_token"].(string), p.id)
	if err != nil {
		t.Fatalf("the verifier refused the user token: %v", err)
	}
	if claims.Subject != "usr:"+uid || claims.Audience != p.id || claims.Issuer != e2eIssuer || claims.Scope != "read" ||
		claims.ClientID != p.clientID || claims.Email != "alice@x.test" || !claims.EmailVerified || claims.ID == "" ||
		claims.Expires-claims.IssuedAt != 3600 {
		t.Fatalf("claims: %+v", claims)
	}
	if _, err := srv.Core.VerifyToken(tk["access_token"].(string), "svc_other"); err == nil {
		t.Fatal("user token verified for another audience")
	}
	// A user token is for the product, not for Squawk's own API or console.
	if code, _ := do(t, "GET", ts.URL+"/v1/me", "Bearer "+tk["access_token"].(string), "", ""); code != 401 {
		t.Fatalf("user token on /v1/me: %d", code)
	}
	if code, _ := do(t, "GET", ts.URL+"/admin/services", "Bearer "+tk["access_token"].(string), "", ""); code != 401 {
		t.Fatalf("user token on /admin: %d", code)
	}

	// Store: counter persisted on the credential, last sign-in stamped.
	stored, err := mem.GetUserPasskeyByCred(ctx, p.id, e2eB64.EncodeToString(key.credID))
	if err != nil || stored.UserID != uid || e2eSignCount(t, stored.Data) != 2 {
		t.Fatalf("stored user passkey: %+v %v", stored, err)
	}
	if code, got := do(t, "GET", ts.URL+"/v1/users/"+uid, p.svcTok, "", ""); code != 200 || got["last_login_at"] == nil {
		t.Fatalf("user after sign-in: %d %v", code, got)
	}
	e2eWantAudit(t, mem, mark,
		"oauth.authorize.request actor=anonymous ip=127.0.0.1 client=* authz=*",
		"user.login actor=usr:* ip=127.0.0.1 passkey",
		"oauth.approve actor=usr:* ip=127.0.0.1 client=* scope=read",
		"oauth.token.denied actor=anonymous ip=127.0.0.1 client=* code mismatch",
		"oauth.authorize.request actor=anonymous ip=127.0.0.1 client=* authz=*",
		"user.login actor=usr:* ip=127.0.0.1 passkey",
		"oauth.approve actor=usr:* ip=127.0.0.1 client=* scope=read",
		"oauth.token actor=usr:* ip=127.0.0.1 client=* family=*",
	)

	// Refresh rotates; presenting the old token again revokes the family.
	code, tk2 := p.refresh(t, tk["refresh_token"])
	if code != 200 || tk2["refresh_token"] == tk["refresh_token"] || tk2["scope"] != "read" {
		t.Fatalf("refresh: %d %v", code, tk2)
	}
	if c2, err := srv.Core.VerifyToken(tk2["access_token"].(string), p.id); err != nil || c2.Subject != "usr:"+uid || c2.Audience != p.id || c2.Email != "alice@x.test" {
		t.Fatalf("refreshed token: %+v %v", c2, err)
	}
	if code, body := p.refresh(t, tk["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse: %d %v", code, body)
	}
	if code, body := p.refresh(t, tk2["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the family was revoked: %d %v", code, body)
	}

	// A user's role decides the scope of the next sign-in.
	if code, body := do(t, "PATCH", ts.URL+"/v1/users/"+uid, p.svcTok, "application/json", `{"roles":["editor"]}`); code != 200 {
		t.Fatalf("patch roles: %d %v", code, body)
	}
	code, fin = p.passkeyLogin(t, key, "read write")
	if code != 200 {
		t.Fatalf("sign-in as editor: %d %v", code, fin)
	}
	if code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier); code != 200 || tk["scope"] != "read write" {
		t.Fatalf("editor exchange: %d %v", code, tk)
	}
}

func TestE2EUserPasskeySignInRejected(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	ctx := context.Background()
	p := e2eNewProduct(t, ts, "finforge", true)
	uid, key := p.newUser(t, "alice@x.test")
	bobID, bobKey := p.newUser(t, "bob@x.test")
	begin := func() (string, any) {
		t.Helper()
		return p.begin(t, "/v1/login/passkey/begin", p.authorize(t, "read"))
	}
	reject := func(what, challengeID, body string) {
		t.Helper()
		code, out := p.finish(t, "/v1/login/passkey/finish", challengeID, body)
		e2eRejected(t, what, code, out)
	}

	// Wrong challenge, consumed challenge, replay: as for the owner.
	lc := p.authorize(t, "read")
	chA, optsA := p.begin(t, "/v1/login/passkey/begin", lc)
	chB, optsB := p.begin(t, "/v1/login/passkey/begin", lc)
	forB := key.assert(t, optsB, p.origin)
	reject("answer to another challenge", chA, forB)
	reject("challenge reused after a failure", chA, key.assert(t, optsA, p.origin, func(a *e2eAssertion) { a.SignCount = 1 }))
	code, fin := p.finish(t, "/v1/login/passkey/finish", chB, forB)
	if code != 200 || fin["user"].(map[string]any)["id"] != uid {
		t.Fatalf("sign-in after a failure on another challenge: %d %v", code, fin)
	}
	okCode := p.code(t, fin["redirect_to"])
	reject("replayed assertion", chB, forB)
	reject("empty challenge id", "", forB)
	reject("unknown challenge id", "nope", forB)
	// The rejected replay did not spoil the sign-in that succeeded.
	if code, tk := p.exchange(t, okCode, p.verifier); code != 200 {
		t.Fatalf("exchange after a replay attempt: %d %v", code, tk)
	}
	// The login_challenge was spent by that sign-in: no second ceremony on it.
	if code, body := p.post(t, "/v1/login/passkey/begin", `{"login_challenge":"`+lc+`"}`); code != 404 {
		t.Fatalf("begin on a completed login_challenge: %d %v", code, body)
	}

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tampered := []struct {
		what string
		f    func(*e2eAssertion)
	}{
		{"signature from a different key", func(a *e2eAssertion) { a.Key = other }},
		{"another user's key on this credential", func(a *e2eAssertion) { a.Key = bobKey.key }},
		{"unknown credential id", func(a *e2eAssertion) { a.CredID = []byte("0123456789abcdef") }},
		{"another user's handle", func(a *e2eAssertion) { a.UserHandle = []byte(bobID) }},
		{"no user handle", func(a *e2eAssertion) { a.UserHandle = nil }},
		{"wrong origin", func(a *e2eAssertion) { a.Origin = e2eIssuer }},
		{"wrong rp id", func(a *e2eAssertion) { a.RPID = e2eOwnerRP }},
		{"registration client data", func(a *e2eAssertion) { a.Type = "webauthn.create" }},
		{"user not verified", func(a *e2eAssertion) { a.Flags = 0x01 }},
		{"sign counter not increased", func(a *e2eAssertion) { a.SignCount = 1 }},
	}
	for _, tc := range tampered {
		chID, opts := begin()
		reject(tc.what, chID, key.assert(t, opts, p.origin, tc.f))
	}
	stored, _ := mem.GetUserPasskeyByCred(ctx, p.id, e2eB64.EncodeToString(key.credID))
	if e2eSignCount(t, stored.Data) != 1 {
		t.Fatalf("sign count after rejected attempts: %v", e2eSignCount(t, stored.Data))
	}

	// Another service cannot finish this service's ceremony, nor accept its passkeys.
	q := e2eNewProduct(t, ts, "league", true)
	chID, opts := begin()
	body := key.assert(t, opts, p.origin)
	if code, out := q.finish(t, "/v1/login/passkey/finish", chID, body); code != 401 || out["error"] != "passkey_rejected" {
		t.Fatalf("another service finishing the ceremony: %d %v", code, out)
	}
	chID, opts = q.begin(t, "/v1/login/passkey/begin", q.authorize(t, "read"))
	if code, out := q.finish(t, "/v1/login/passkey/finish", chID, key.assert(t, opts, q.origin)); code != 401 || out["error"] != "passkey_rejected" {
		t.Fatalf("a passkey from another service: %d %v", code, out)
	}
	// A registration challenge is not a sign-in challenge.
	code, rb := p.post(t, "/v1/users/"+uid+"/passkeys/begin", "")
	if code != 200 {
		t.Fatalf("passkeys/begin: %d %v", code, rb)
	}
	_, opts = begin()
	reject("registration challenge at the sign-in finish", rb["challenge_id"].(string), key.assert(t, opts, p.origin))

	// An account whose address is unproven has a passkey but may not sign in.
	_, carolKey := p.newUnverifiedUser(t, "carol@x.test")
	if code, out := p.passkeyLogin(t, carolKey, "read"); code != 403 || out["error"] != "email_unverified" || out["redirect_to"] != nil {
		t.Fatalf("unverified account: %d %v", code, out)
	}

	// Disabled account: a valid assertion is refused with 403, no code issued.
	if code, out := do(t, "PATCH", ts.URL+"/v1/users/"+uid, p.svcTok, "application/json", `{"status":"disabled"}`); code != 200 || out["status"] != "disabled" {
		t.Fatalf("disable: %d %v", code, out)
	}
	mark := len(mem.Audit)
	key.signCount = 10
	code, out := p.passkeyLogin(t, key, "read")
	if code != 403 || out["error"] != "account_disabled" || out["redirect_to"] != nil {
		t.Fatalf("disabled account: %d %v", code, out)
	}
	e2eWantAudit(t, mem, mark,
		"oauth.authorize.request actor=anonymous ip=127.0.0.1 client=* authz=*",
		"user.login_denied actor=usr:* ip=127.0.0.1 disabled",
	)
	// Bob is unaffected; alice signs in again once re-enabled.
	if code, out := p.passkeyLogin(t, bobKey, "read"); code != 200 || out["user"].(map[string]any)["id"] != bobID {
		t.Fatalf("bob: %d %v", code, out)
	}
	if code, out := do(t, "PATCH", ts.URL+"/v1/users/"+uid, p.svcTok, "application/json", `{"status":"active"}`); code != 200 {
		t.Fatalf("enable: %d %v", code, out)
	}
	if code, out := p.passkeyLogin(t, key, "read"); code != 200 || out["user"].(map[string]any)["id"] != uid {
		t.Fatalf("re-enabled account: %d %v", code, out)
	}
	// A deleted account's passkey is gone with it.
	if code, _ := do(t, "DELETE", ts.URL+"/v1/users/"+uid, p.svcTok, "", ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	chID, opts = begin()
	reject("deleted account", chID, key.assert(t, opts, p.origin))
}

// A refresh token from a real passkey sign-in stops working when the account
// is disabled or signed out everywhere.
func TestE2EUserSessionRevocation(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	p := e2eNewProduct(t, ts, "finforge", true)
	uid, key := p.newUser(t, "alice@x.test")
	signIn := func() map[string]any {
		t.Helper()
		code, fin := p.passkeyLogin(t, key, "read")
		if code != 200 {
			t.Fatalf("sign-in: %d %v", code, fin)
		}
		code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier)
		if code != 200 {
			t.Fatalf("exchange: %d %v", code, tk)
		}
		return tk
	}
	tk := signIn()
	if code, body := do(t, "PATCH", ts.URL+"/v1/users/"+uid, p.svcTok, "application/json", `{"status":"disabled"}`); code != 200 {
		t.Fatalf("disable: %d %v", code, body)
	}
	if code, body := p.refresh(t, tk["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh for a disabled account: %d %v", code, body)
	}
	if code, body := do(t, "PATCH", ts.URL+"/v1/users/"+uid, p.svcTok, "application/json", `{"status":"active"}`); code != 200 {
		t.Fatalf("enable: %d %v", code, body)
	}
	tk = signIn()
	time.Sleep(5 * time.Millisecond) // logout-everywhere compares instants
	if code, _ := do(t, "POST", ts.URL+"/v1/users/"+uid+"/logout-everywhere", p.svcTok, "", ""); code != 204 {
		t.Fatalf("logout-everywhere: %d", code)
	}
	if code, body := p.refresh(t, tk["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after logout-everywhere: %d %v", code, body)
	}
	time.Sleep(5 * time.Millisecond)
	tk = signIn()
	if code, body := p.refresh(t, tk["refresh_token"]); code != 200 {
		t.Fatalf("refresh of a sign-in after logout-everywhere: %d %v", code, body)
	}
}

// ── owner on a product's login page ────────────────────────────────────────

func TestE2EOwnerSignInOnProduct(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	srv := lastServer
	key := e2eOwnerRegister(t, ts)
	p := e2eNewProduct(t, ts, "finforge", false)
	mark := len(mem.Audit)

	lc := p.authorize(t, "read write")
	chID, opts := p.begin(t, "/v1/login/owner/begin", lc)
	if pk := opts.(map[string]any)["publicKey"].(map[string]any); pk["rpId"] != e2eOwnerRP || pk["userVerification"] != "required" {
		t.Fatalf("owner request options on a product: %v", pk)
	}
	// The assertion comes from the product's page, for the owner's RP ID.
	code, fin := p.finish(t, "/v1/login/owner/finish", chID, key.assert(t, opts, p.origin))
	if code != 200 || fin["subject"] != "owner" {
		t.Fatalf("login/owner/finish: %d %v", code, fin)
	}
	code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier)
	if code != 200 || tk["scope"] != "read write" {
		t.Fatalf("exchange: %d %v", code, tk)
	}
	claims, err := srv.Core.VerifyToken(tk["access_token"].(string), p.id)
	if err != nil || claims.Subject != "owner" || claims.Audience != p.id || claims.Issuer != e2eIssuer || claims.Scope != "read write" || claims.ClientID != p.clientID || claims.Email != "" {
		t.Fatalf("owner claims: %+v %v", claims, err)
	}
	e2eWantAudit(t, mem, mark,
		"oauth.authorize.request actor=anonymous ip=127.0.0.1 client=* authz=*",
		"owner.login actor=owner ip=127.0.0.1 pk=* service=*",
		"oauth.approve actor=owner ip=127.0.0.1 client=* scope=read write via=login",
		"oauth.token actor=owner ip=127.0.0.1 client=* family=*",
	)
	// No console session came out of it.
	if code, body := do(t, "GET", ts.URL+"/admin/session", "", "", ""); code != 200 || body["authenticated"] != false {
		t.Fatalf("console session after a product sign-in: %d %v", code, body)
	}

	// Refresh, then log out everywhere from the console: the refresh dies.
	code, tk2 := p.refresh(t, tk["refresh_token"])
	if code != 200 {
		t.Fatalf("owner refresh: %d %v", code, tk2)
	}
	time.Sleep(5 * time.Millisecond)
	if code, _ := do(t, "POST", ts.URL+"/admin/logout-everywhere", "Bearer "+adminToken, "", ""); code != 204 {
		t.Fatalf("logout-everywhere: %d", code)
	}
	if code, body := p.refresh(t, tk2["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("owner refresh after logout-everywhere: %d %v", code, body)
	}

	// The two kinds of owner challenge do not cross: a product's challenge
	// opens no console session, a console challenge completes no authorization.
	chID, opts = p.begin(t, "/v1/login/owner/begin", p.authorize(t, "read"))
	code, out, hdr := e2eOwnerFinish(t, ts, chID, key.assert(t, opts, e2eIssuer))
	e2eRejected(t, "product challenge at the console", code, out)
	if e2eSessionCookie(t, hdr) != nil {
		t.Fatal("product challenge at the console set a cookie")
	}
	chID, opts = e2eOwnerBegin(t, ts)
	code, out = p.finish(t, "/v1/login/owner/finish", chID, key.assert(t, opts, p.origin))
	e2eRejected(t, "console challenge at a product", code, out)
	// From the console's origin, which is not one of the product's.
	chID, opts = p.begin(t, "/v1/login/owner/begin", p.authorize(t, "read"))
	code, out = p.finish(t, "/v1/login/owner/finish", chID, key.assert(t, opts, e2eIssuer))
	e2eRejected(t, "owner assertion from a foreign origin", code, out)
	// Another product cannot finish it, and a user's passkey is not the owner's.
	q := e2eNewProduct(t, ts, "league", true)
	chID, opts = p.begin(t, "/v1/login/owner/begin", p.authorize(t, "read"))
	code, out = q.finish(t, "/v1/login/owner/finish", chID, key.assert(t, opts, p.origin))
	e2eRejected(t, "another service finishing the owner ceremony", code, out)
	_, userKey := q.newUser(t, "mallory@x.test")
	chID, opts = q.begin(t, "/v1/login/owner/begin", q.authorize(t, "read"))
	code, out = q.finish(t, "/v1/login/owner/finish", chID, userKey.assert(t, opts, q.origin))
	e2eRejected(t, "a user's passkey as the owner", code, out)
	// And the owner's passkey is not a user's.
	chID, opts = q.begin(t, "/v1/login/passkey/begin", q.authorize(t, "read"))
	code, out = q.finish(t, "/v1/login/passkey/finish", chID, key.assert(t, opts, q.origin))
	e2eRejected(t, "the owner's passkey as a user", code, out)
	// After all that the owner still signs in.
	chID, opts = q.begin(t, "/v1/login/owner/begin", q.authorize(t, "read"))
	if code, fin := q.finish(t, "/v1/login/owner/finish", chID, key.assert(t, opts, q.origin)); code != 200 || fin["subject"] != "owner" {
		t.Fatalf("owner on the second product: %d %v", code, fin)
	}
}

// The owner proves a passkey for a login_challenge that is already spent (a
// second tab finishing after the first): the assertion is good, there is no
// authorization left to complete, and the page is told to start over.
func TestE2EOwnerSignInOnSpentLoginChallenge(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	key := e2eOwnerRegister(t, ts)
	p := e2eNewProduct(t, ts, "finforge", false)

	lc := p.authorize(t, "read")
	chA, optsA := p.begin(t, "/v1/login/owner/begin", lc)
	chB, optsB := p.begin(t, "/v1/login/owner/begin", lc)
	if code, fin := p.finish(t, "/v1/login/owner/finish", chA, key.assert(t, optsA, p.origin)); code != 200 || fin["subject"] != "owner" {
		t.Fatalf("first tab: %d %v", code, fin)
	}
	mark := len(mem.Audit)
	code, out := p.finish(t, "/v1/login/owner/finish", chB, key.assert(t, optsB, p.origin))
	if code != 404 || len(out) != 2 || out["error"] != "not_found" || out["detail"] != "login_challenge expired; start over" {
		t.Fatalf("second tab on a spent login_challenge: %d %v", code, out)
	}
	// The passkey was accepted; no code was issued.
	e2eWantAudit(t, mem, mark, "owner.login actor=owner ip=127.0.0.1 pk=* service=*")
	// The failure did not cost the owner anything: a fresh challenge works.
	chID, opts := p.begin(t, "/v1/login/owner/begin", p.authorize(t, "read"))
	if code, fin := p.finish(t, "/v1/login/owner/finish", chID, key.assert(t, opts, p.origin)); code != 200 || fin["subject"] != "owner" {
		t.Fatalf("after a spent login_challenge: %d %v", code, fin)
	}
}

// ── connector OAuth, approved from a real console session ──────────────────

func TestE2EConnectorOAuthWithPasskeySession(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	srv := lastServer
	admin := "Bearer " + adminToken
	key := e2eOwnerRegister(t, ts)

	_, svc := do(t, "POST", ts.URL+"/admin/services", admin, "application/json", `{"name":"FinForge","slug":"finforge"}`)
	id := svc["id"].(string)
	do(t, "POST", ts.URL+"/admin/services/"+id+"/resources", admin, "application/json", `{"resource":"https://finforge.test/mcp"}`)
	do(t, "PUT", ts.URL+"/admin/services/"+id+"/permissions", admin, "application/json", `{"scopes":["read","write"],"roles":{"viewer":["read"]}}`)
	code, reg := do(t, "POST", ts.URL+"/oauth/register", "", "application/json", `{"client_name":"Claude","redirect_uris":["https://claude.ai/cb"],"token_endpoint_auth_method":"none"}`)
	if code != 201 {
		t.Fatalf("register: %d %v", code, reg)
	}
	clientID := reg["client_id"].(string)
	verifier := strings.Repeat("c", 64)
	sum := sha256.Sum256([]byte(verifier))
	authorize := func() string {
		t.Helper()
		q := url.Values{"client_id": {clientID}, "redirect_uri": {"https://claude.ai/cb"}, "response_type": {"code"}, "state": {"s9"},
			"resource": {"https://finforge.test/mcp"}, "scope": {"read"}, "code_challenge": {e2eB64.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		resp, err := e2eNoRedirect.Get(ts.URL + "/oauth/authorize?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if resp.StatusCode != 302 || loc.Path != "/admin" || loc.Query().Get("approve") == "" {
			t.Fatalf("authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		return loc.Query().Get("approve")
	}
	authzID := authorize()

	// The owner signs in with the passkey and approves: no hand-made session.
	tok := e2eOwnerLogin(t, ts, key)
	hdr := map[string]string{"Cookie": sessionCookie + "=" + tok, "Origin": e2eIssuer}
	if code, pend, _ := e2eCall(t, "GET", ts.URL+"/admin/authorize/"+authzID, hdr, ""); code != 200 || pend["client_name"] != "Claude" {
		t.Fatalf("pending: %d %v", code, pend)
	}
	// Without the Origin header the cookie does not approve (CSRF).
	if code, body, _ := e2eCall(t, "POST", ts.URL+"/admin/authorize/"+authzID+"/approve", map[string]string{"Cookie": hdr["Cookie"]}, ""); code != 401 {
		t.Fatalf("approve without Origin: %d %v", code, body)
	}
	mark := len(mem.Audit)
	code, out, _ := e2eCall(t, "POST", ts.URL+"/admin/authorize/"+authzID+"/approve", hdr, "")
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	cb, _ := url.Parse(out["redirect_to"].(string))
	if cb.Scheme+"://"+cb.Host+cb.Path != "https://claude.ai/cb" || cb.Query().Get("state") != "s9" || cb.Query().Get("code") == "" {
		t.Fatalf("callback: %v", out["redirect_to"])
	}
	exchange := func(code, verifier string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {"https://claude.ai/cb"}}
		return do(t, "POST", ts.URL+"/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
	}
	refresh := func(token any) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {token.(string)}}
		return do(t, "POST", ts.URL+"/oauth/token", "", "application/x-www-form-urlencoded", form.Encode())
	}
	code, tk := exchange(cb.Query().Get("code"), verifier)
	if code != 200 || tk["scope"] != "read" || tk["refresh_token"] == nil {
		t.Fatalf("exchange: %d %v", code, tk)
	}
	claims, err := srv.Core.VerifyToken(tk["access_token"].(string), id)
	if err != nil || claims.Subject != "owner" || claims.Audience != id || claims.Issuer != e2eIssuer || claims.Scope != "read" || claims.ClientID != clientID {
		t.Fatalf("connector claims: %+v %v", claims, err)
	}
	if code, body := exchange(cb.Query().Get("code"), verifier); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("code reuse: %d %v", code, body)
	}
	e2eWantAudit(t, mem, mark,
		"oauth.approve actor=owner ip=127.0.0.1 client=* scope=read via=console",
		"oauth.token actor=owner ip=127.0.0.1 client=* family=*",
	)

	// Refresh chain: rotate twice, replay the first, and the whole family is gone.
	code, tk2 := refresh(tk["refresh_token"])
	if code != 200 || tk2["refresh_token"] == tk["refresh_token"] {
		t.Fatalf("refresh: %d %v", code, tk2)
	}
	if c2, err := srv.Core.VerifyToken(tk2["access_token"].(string), id); err != nil || c2.Subject != "owner" || c2.Scope != "read" {
		t.Fatalf("refreshed claims: %+v %v", c2, err)
	}
	code, tk3 := refresh(tk2["refresh_token"])
	if code != 200 {
		t.Fatalf("second refresh: %d %v", code, tk3)
	}
	mark = len(mem.Audit)
	if code, body := refresh(tk["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse: %d %v", code, body)
	}
	e2eWantAudit(t, mem, mark, "oauth.refresh.reuse actor=anonymous ip=127.0.0.1 client=* family=* revoked")
	if code, body := refresh(tk3["refresh_token"]); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("newest refresh after reuse: %d %v", code, body)
	}

	// A second authorization, with the wrong PKCE verifier at the exchange.
	authzID = authorize()
	code, out, _ = e2eCall(t, "POST", ts.URL+"/admin/authorize/"+authzID+"/approve", hdr, "")
	if code != 200 {
		t.Fatalf("second approve: %d %v", code, out)
	}
	cb, _ = url.Parse(out["redirect_to"].(string))
	if code, body := exchange(cb.Query().Get("code"), strings.Repeat("d", 64)); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", code, body)
	}
}

// ── email code, and a passkey registered from an emailed code ──────────────

func TestE2EEmailCodeSignIn(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	srv := lastServer
	p := e2eNewProduct(t, ts, "codenames", true)
	mail := p.mail
	signIn := func(email string) (int, map[string]any) {
		t.Helper()
		code, b := p.post(t, "/v1/login/email/begin", `{"login_challenge":"`+p.authorize(t, "read")+`","email":"`+email+`"}`)
		if code != 200 {
			t.Fatalf("email/begin: %d %v", code, b)
		}
		return p.finish(t, "/v1/login/email/finish", b["challenge_id"].(string), `{"code":"`+mail.code(t)+`"}`)
	}
	code, fin := signIn("player@x.test")
	if code != 200 {
		t.Fatalf("email/finish: %d %v", code, fin)
	}
	user := fin["user"].(map[string]any)
	uid := user["id"].(string)
	if user["method"] != "email" || user["email_verified"] != true {
		t.Fatalf("user: %v", user)
	}
	code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier)
	if code != 200 || tk["scope"] != "read" {
		t.Fatalf("exchange: %d %v", code, tk)
	}
	claims, err := srv.Core.VerifyToken(tk["access_token"].(string), p.id)
	if err != nil || claims.Subject != "usr:"+uid || claims.Audience != p.id || claims.Issuer != e2eIssuer || claims.Email != "player@x.test" || !claims.EmailVerified {
		t.Fatalf("claims: %+v %v", claims, err)
	}
	e2eWantAudit(t, mem, len(mem.Audit)-4,
		"user.create actor=usr:* ip= method=email",
		"user.login actor=usr:* ip=127.0.0.1 email",
		"oauth.approve actor=usr:* ip=127.0.0.1 client=* scope=read",
		"oauth.token actor=usr:* ip=127.0.0.1 client=* family=*",
	)
	// The same address signs in to the same account.
	if code, fin := signIn("Player@X.test"); code != 200 || fin["user"].(map[string]any)["id"] != uid {
		t.Fatalf("second sign-in: %d %v", code, fin)
	}
	// An email-code challenge is not a passkey challenge, in either direction.
	_, key := p.newUser(t, "pk@x.test")
	chID, opts := p.begin(t, "/v1/login/passkey/begin", p.authorize(t, "read"))
	if code, body := p.finish(t, "/v1/login/email/finish", chID, `{"code":"123456"}`); code != 401 || body["error"] != "code_rejected" {
		t.Fatalf("passkey challenge at the email finish: %d %v", code, body)
	}
	code, body := p.finish(t, "/v1/login/passkey/finish", chID, key.assert(t, opts, p.origin))
	e2eRejected(t, "passkey challenge after the email finish consumed it", code, body)
	// A code mailed before the account was disabled is refused at the finish,
	// and no new code is sent afterwards.
	code, b := p.post(t, "/v1/login/email/begin", `{"login_challenge":"`+p.authorize(t, "read")+`","email":"player@x.test"}`)
	if code != 200 {
		t.Fatalf("email/begin: %d %v", code, b)
	}
	if code, body := do(t, "PATCH", ts.URL+"/v1/users/"+uid, p.svcTok, "application/json", `{"status":"disabled"}`); code != 200 {
		t.Fatalf("disable: %d %v", code, body)
	}
	if code, fin := p.finish(t, "/v1/login/email/finish", b["challenge_id"].(string), `{"code":"`+mail.code(t)+`"}`); code != 403 || fin["error"] != "account_disabled" || fin["redirect_to"] != nil {
		t.Fatalf("disabled account at the finish: %d %v", code, fin)
	}
	if code, body := p.post(t, "/v1/login/email/begin", `{"login_challenge":"`+p.authorize(t, "read")+`","email":"player@x.test"}`); code != 403 || body["error"] != "account_disabled" {
		t.Fatalf("disabled account at the begin: %d %v", code, body)
	}
}

// A provisioned passkey account on an invite-only pool: prove the address
// with a code, register a passkey (which completes that sign-in), then sign
// in again with the passkey.
func TestE2EPasskeyActivationThenSignIn(t *testing.T) {
	ts, mem := newServerWithStore(t, e2eIssuer)
	e2eLogAudit(t, mem)
	srv := lastServer
	p := e2eNewProduct(t, ts, "site", false)
	mail := p.mail
	code, me := do(t, "POST", ts.URL+"/admin/services/"+p.id+"/users", "Bearer "+adminToken, "application/json", `{"email":"me@x.test","method":"passkey"}`)
	if code != 201 {
		t.Fatalf("provision: %d %v", code, me)
	}
	uid := me["id"].(string)
	mark := len(mem.Audit)

	code, b := p.post(t, "/v1/login/passkey/activate/begin", `{"login_challenge":"`+p.authorize(t, "read")+`","email":"me@x.test"}`)
	if code != 200 {
		t.Fatalf("activate/begin: %d %v", code, b)
	}
	code, act := p.finish(t, "/v1/login/passkey/activate/finish", b["challenge_id"].(string), `{"code":"`+mail.code(t)+`"}`)
	if code != 200 || act["user"].(map[string]any)["id"] != uid {
		t.Fatalf("activate/finish: %d %v", code, act)
	}
	key, body := e2eRegister(t, act["options"], p.origin)
	code, fin := p.finish(t, "/v1/users/"+uid+"/passkeys/finish", act["challenge_id"].(string), body)
	if code != 201 || fin["user_id"] != uid {
		t.Fatalf("passkeys/finish: %d %v", code, fin)
	}
	code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier)
	if code != 200 {
		t.Fatalf("exchange after activation: %d %v", code, tk)
	}
	claims, err := srv.Core.VerifyToken(tk["access_token"].(string), p.id)
	if err != nil || claims.Subject != "usr:"+uid || claims.Audience != p.id || claims.Email != "me@x.test" || !claims.EmailVerified {
		t.Fatalf("claims after activation: %+v %v", claims, err)
	}
	e2eWantAudit(t, mem, mark,
		"oauth.authorize.request actor=anonymous ip=127.0.0.1 client=* authz=*",
		"user.email_code.sent actor=usr:* ip=127.0.0.1 activate email=me@x.test",
		"user.passkey.register actor=usr:* ip=127.0.0.1 pk=*",
		"user.login actor=usr:* ip=127.0.0.1 passkey activation",
		"oauth.approve actor=usr:* ip=127.0.0.1 client=* scope=read",
		"oauth.token actor=usr:* ip=127.0.0.1 client=* family=*",
	)
	// The registration body cannot be replayed for a second code.
	if code, body := p.finish(t, "/v1/users/"+uid+"/passkeys/finish", act["challenge_id"].(string), body); code != 400 || body["error"] != "passkey_rejected" {
		t.Fatalf("registration replay: %d %v", code, body)
	}
	// The passkey registered that way signs in.
	code, fin = p.passkeyLogin(t, key, "read")
	if code != 200 || fin["user"].(map[string]any)["id"] != uid {
		t.Fatalf("sign-in with the activated passkey: %d %v", code, fin)
	}
	if code, tk := p.exchange(t, p.code(t, fin["redirect_to"]), p.verifier); code != 200 {
		t.Fatalf("exchange: %d %v", code, tk)
	}
}

// A passkey finish pointed at an email-code challenge of the same service must
// be refused like any other wrong challenge. It used to panic (nil WebAuthn
// session) and the caller got no response at all.
func TestE2EPasskeyFinishOnEmailCodeChallenge(t *testing.T) {
	ts, _ := newServerWithStore(t, e2eIssuer)
	p := e2eNewProduct(t, ts, "codenames", true)
	_, key := p.newUser(t, "pat@x.test")
	_, opts := p.begin(t, "/v1/login/passkey/begin", p.authorize(t, "read"))
	code, b := p.post(t, "/v1/login/email/begin", `{"login_challenge":"`+p.authorize(t, "read")+`","email":"player@x.test"}`)
	if code != 200 {
		t.Fatalf("email/begin: %d %v", code, b)
	}
	code, fin := p.finish(t, "/v1/login/passkey/finish", b["challenge_id"].(string), key.assert(t, opts, p.origin))
	e2eRejected(t, "passkey finish on an email-code challenge", code, fin)
}
