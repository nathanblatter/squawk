package ceremony

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nathanblatter/squawk/internal/store"
)

func TestPasskeyName(t *testing.T) {
	long := strings.Repeat("x", 80)
	for in, want := range map[string]string{
		"": "Passkey", "   ": "Passkey", "  Phone ": "Phone", "MacBook": "MacBook",
		long: long[:60], strings.Repeat("y", 60): strings.Repeat("y", 60),
	} {
		if got := PasskeyName(in); got != want {
			t.Errorf("PasskeyName(%q) = %q, want %q", in, got, want)
		}
	}
}

type waUser struct{ creds []webauthn.Credential }

func (waUser) WebAuthnID() []byte                           { return []byte("u1") }
func (waUser) WebAuthnName() string                         { return "u" }
func (waUser) WebAuthnDisplayName() string                  { return "U" }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// The registration policy as a browser receives it.
func TestRPAndRegistrationOptions(t *testing.T) {
	rp, err := NewRP("example.test", "Example", []string{"https://app.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	existing := []webauthn.Credential{{ID: []byte("abc")}}
	opts, sess, err := rp.BeginRegistration(waUser{creds: existing}, RegistrationOptions(existing)...)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(opts)
	var out struct {
		PublicKey struct {
			RP                     struct{ ID, Name string }
			Timeout                int
			AuthenticatorSelection struct {
				ResidentKey      string
				UserVerification string
			}
			ExcludeCredentials []struct{ ID string }
		}
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	pk := out.PublicKey
	if pk.RP.ID != "example.test" || pk.RP.Name != "Example" || pk.Timeout != int(TTL.Milliseconds()) ||
		pk.AuthenticatorSelection.ResidentKey != "required" || pk.AuthenticatorSelection.UserVerification != "required" ||
		len(pk.ExcludeCredentials) != 1 || pk.ExcludeCredentials[0].ID != "YWJj" {
		t.Fatalf("creation options: %s", raw)
	}
	if left := time.Until(sess.Expires); left <= 0 || left > TTL {
		t.Fatalf("session expires in %v, want within %v", left, TTL)
	}
	if _, err := NewRP("", "Example", nil); err == nil {
		t.Fatal("an RP without id or origins must be refused")
	}
}

func TestSaveLoad(t *testing.T) {
	type row struct {
		Kind string `json:"kind"`
		N    int    `json:"n"`
	}
	ctx := context.Background()
	st := store.NewMemory()
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	if err := Save(ctx, st, "c1", row{Kind: "login", N: 2}, now.Add(TTL)); err != nil {
		t.Fatal(err)
	}
	got, err := Load[row](ctx, st, "c1", now)
	if err != nil || got != (row{Kind: "login", N: 2}) {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	// Single use, expiry, empty id and undecodable rows are all "not found".
	if _, err := Load[row](ctx, st, "c1", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second load: %v", err)
	}
	_ = Save(ctx, st, "c2", row{Kind: "login"}, now.Add(TTL))
	if _, err := Load[row](ctx, st, "c2", now.Add(TTL)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := Load[row](ctx, st, "", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty id: %v", err)
	}
	_ = st.PutChallenge(ctx, "c3", []byte("not json"), now.Add(TTL))
	if got, err := Load[row](ctx, st, "c3", now); !errors.Is(err, store.ErrNotFound) || got != (row{}) {
		t.Fatalf("corrupt row: %+v, %v", got, err)
	}
}
