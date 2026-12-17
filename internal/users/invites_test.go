package users

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"

	"github.com/nathanblatter/squawk/internal/store"
)

// attestation builds the body a browser would post after
// navigator.credentials.create: a fresh ES256 credential with "none"
// attestation, user present and verified, for the given creation options.
func attestation(t *testing.T, opts *protocol.CredentialCreation, origin string) *http.Request {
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
	rp := sha256.Sum256([]byte(opts.Response.RelyingParty.ID))
	var auth bytes.Buffer
	auth.Write(rp[:])
	auth.WriteByte(0x45)           // user present, user verified, attested credential data
	auth.Write([]byte{0, 0, 0, 0}) // sign count
	auth.Write(make([]byte, 16))   // aaguid
	_ = binary.Write(&auth, binary.BigEndian, uint16(len(credID)))
	auth.Write(credID)
	auth.Write(cose)
	obj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	client, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": opts.Response.Challenge.String(), "origin": origin})
	body, _ := json.Marshal(map[string]any{
		"id": enc(credID), "rawId": enc(credID), "type": "public-key",
		"response": map[string]any{"clientDataJSON": enc(client), "attestationObject": enc(obj)},
	})
	return httptest.NewRequest("POST", "/", bytes.NewReader(body))
}

func TestPasskeyInvites(t *testing.T) {
	u, mem, svc := newUsers(t)
	ctx := context.Background()
	const origin = "https://finforge.test"
	// Invites are the product's way in on an invite-only pool.
	_ = mem.UpdateServiceLogin(ctx, svc.ID, svc.LoginURL, svc.RPID, svc.Origins, svc.DefaultRoles, false)
	svc, _ = mem.GetService(ctx, svc.ID)

	ownerOnly := store.Service{ID: "svc_o", Slug: "o", Name: "O", Status: "active", CreatedAt: u.Now()}
	_ = mem.CreateService(ctx, ownerOnly)
	noRP := svc
	noRP.RPID = ""
	bad := []struct {
		svc store.Service
		in  InviteRequest
		err error
	}{
		{ownerOnly, InviteRequest{Username: "team-14"}, ErrNotUserPool},
		{noRP, InviteRequest{Username: "team-14"}, ErrNoWebAuthn},
		{svc, InviteRequest{Username: ""}, ErrInvalidUsername},
		{svc, InviteRequest{Username: "team 14"}, ErrInvalidUsername},
		{svc, InviteRequest{Username: "team-14", Roles: []string{"boss"}}, ErrInvalidRole},
		{svc, InviteRequest{Username: "team-14", TTL: time.Minute}, ErrInvalidTTL},
		{svc, InviteRequest{Username: "team-14", TTL: InviteTTLMax + time.Second}, ErrInvalidTTL},
	}
	for _, c := range bad {
		if _, err := u.MintPasskeyInvite(ctx, c.svc, c.in); !errors.Is(err, c.err) {
			t.Fatalf("%+v: got %v want %v", c.in, err, c.err)
		}
	}
	if users, _, _ := mem.ListUsers(ctx, svc.ID, 10, ""); len(users) != 0 {
		t.Fatalf("a refused mint created an account: %+v", users)
	}

	inv, err := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: " Team-14 ", Name: "Kaylee", Roles: []string{"editor"}})
	if err != nil {
		t.Fatal(err)
	}
	got := inv.User
	if got.Method != MethodPasskey || got.Identity != "username:team-14" || got.Username != "Team-14" || got.Email != "" || !got.EmailVerified ||
		got.Name != "Kaylee" || len(got.Roles) != 1 || got.Roles[0] != "editor" || !inv.ExpiresAt.Equal(u.Now().Add(InviteTTLDefault)) {
		t.Fatalf("invited account: %+v expires %v", got, inv.ExpiresAt)
	}
	// Minting again reaches the same account with a different link; name and roles are not rewritten.
	again, err := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: "team-14", Name: "Someone Else", TTL: time.Hour})
	if err != nil || again.User.ID != got.ID || again.User.Name != "Kaylee" || again.Token == inv.Token || again.ID == inv.ID {
		t.Fatalf("re-invite: %+v %v", again, err)
	}

	// Junk, and a real token presented by another service, are refused; the latter stays valid.
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, svc, "sqpi_nope", "", "ip"); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("junk token: %v", err)
	}
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, svc, "nope", "", "ip"); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("malformed token: %v", err)
	}
	other := svc
	other.ID = "svc_other"
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, other, inv.Token, "", "ip"); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("token at another service: %v", err)
	}
	if err := u.RevokePasskeyInvite(ctx, other, inv.ID); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("revoke by another service: %v", err)
	}

	// Opening the link does not spend it: two tabs both get options.
	opts1, reg1, user, err := u.RedeemPasskeyInvite(ctx, svc, inv.Token, "authz-1", "ip")
	if err != nil || user.ID != got.ID || opts1.Response.User.Name != "Team-14" || opts1.Response.User.DisplayName != "Kaylee" {
		t.Fatalf("redeem: %+v %v", opts1, err)
	}
	opts2, reg2, _, err := u.RedeemPasskeyInvite(ctx, svc, inv.Token, "authz-2", "ip")
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	// A failed ceremony does not spend it either.
	junk := httptest.NewRequest("POST", "/", bytes.NewReader([]byte(`{"id":"junk"}`)))
	if _, _, err := u.FinishRegisterPasskey(ctx, svc, reg1, "Phone", junk); !errors.Is(err, ErrCeremony) {
		t.Fatalf("junk attestation: %v", err)
	}
	opts1, reg1, _, err = u.RedeemPasskeyInvite(ctx, svc, inv.Token, "authz-1", "ip")
	if err != nil {
		t.Fatalf("retry after a failed ceremony: %v", err)
	}

	// The first registration to finish spends the link and completes its sign-in.
	pk, authz, err := u.FinishRegisterPasskey(ctx, svc, reg1, "Phone", attestation(t, opts1, origin))
	if err != nil || authz != "authz-1" || pk.UserID != got.ID {
		t.Fatalf("finish: %+v %q %v", pk, authz, err)
	}
	// The other tab loses, and nothing of it is stored.
	if _, _, err := u.FinishRegisterPasskey(ctx, svc, reg2, "Laptop", attestation(t, opts2, origin)); !errors.Is(err, ErrCeremony) {
		t.Fatalf("second finish on a spent invite: %v", err)
	}
	if keys, _ := mem.ListUserPasskeys(ctx, svc.ID, got.ID); len(keys) != 1 {
		t.Fatalf("passkeys after one invite: %d", len(keys))
	}
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, svc, inv.Token, "", "ip"); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("spent token: %v", err)
	}
	after, _ := u.Get(ctx, svc.ID, got.ID)
	if after.LastLoginAt.IsZero() {
		t.Fatal("redeeming with a login_challenge is a sign-in")
	}
	for kind, want := range map[string]int{"user.invite.mint": 2, "user.invite.redeem": 1, "user.passkey.register": 1} {
		if n := countAudit(t, mem, kind); n != want {
			t.Fatalf("audit %s: %d want %d", kind, n, want)
		}
	}

	// The second link (a new device) still works on the same account, then revocation and expiry.
	opts3, reg3, _, err := u.RedeemPasskeyInvite(ctx, svc, again.Token, "", "ip")
	if err != nil {
		t.Fatal(err)
	}
	if _, authz, err := u.FinishRegisterPasskey(ctx, svc, reg3, "", attestation(t, opts3, origin)); err != nil || authz != "" {
		t.Fatalf("second device: %q %v", authz, err)
	}
	third, _ := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: "team-14"})
	if err := u.RevokePasskeyInvite(ctx, svc, third.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := u.RevokePasskeyInvite(ctx, svc, third.ID); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("revoke twice: %v", err)
	}
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, svc, third.Token, "", "ip"); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("revoked token: %v", err)
	}
	fourth, _ := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: "team-14", TTL: time.Hour})
	start := u.Now()
	u.Now = func() time.Time { return start.Add(time.Hour) }
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, svc, fourth.Token, "", "ip"); !errors.Is(err, ErrInviteRejected) {
		t.Fatalf("expired token: %v", err)
	}

	// A link never takes over a password account, and a disabled account gets none.
	if _, err := u.ProvisionPassword(ctx, svc, PasswordAccount{Username: "jdoe", Password: "correct horse"}); err != nil {
		t.Fatal(err)
	}
	if _, err := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: "JDoe"}); !errors.Is(err, ErrWrongMethod) {
		t.Fatalf("invite onto a password account: %v", err)
	}
	fifth, _ := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: "team-14"})
	disabled := "disabled"
	if _, err := u.Update(ctx, svc, got.ID, nil, &disabled, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := u.RedeemPasskeyInvite(ctx, svc, fifth.Token, "", "ip"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("redeem on a disabled account: %v", err)
	}
	if _, err := u.MintPasskeyInvite(ctx, svc, InviteRequest{Username: "team-14"}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("mint for a disabled account: %v", err)
	}
}
