// Package ceremony holds what the owner's and the end users' sign-in
// ceremonies have in common: the WebAuthn policy (timeouts, what kind of
// passkey may be registered, how it is named) and the single-use challenge
// rows both keep in the store. One copy, so the two cannot drift apart.
package ceremony

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nathanblatter/squawk/internal/store"
)

// TTL bounds a WebAuthn ceremony, from options issued to response verified.
const TTL = 5 * time.Minute

// PasskeyNameMax caps the label a person gives a passkey.
const PasskeyNameMax = 60

// NewRP builds a relying party whose ceremonies time out after TTL.
func NewRP(rpID, displayName string, origins []string) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID: rpID, RPDisplayName: displayName, RPOrigins: origins,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: TTL, TimeoutUVD: TTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: TTL, TimeoutUVD: TTL},
		},
	})
}

// RegistrationOptions is the policy for every new passkey: discoverable
// (sign-in is usernameless), user verification required, and no second
// credential on an authenticator that already holds one of existing.
func RegistrationOptions(existing []webauthn.Credential) []webauthn.RegistrationOption {
	exclude := make([]protocol.CredentialDescriptor, 0, len(existing))
	for _, c := range existing {
		exclude = append(exclude, c.Descriptor())
	}
	return []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude),
	}
}

// PasskeyName tidies the label for a new passkey: trimmed, "Passkey" when
// empty, cut at PasskeyNameMax bytes.
func PasskeyName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > PasskeyNameMax {
		name = name[:PasskeyNameMax]
	}
	return name
}

// Save stores v as the challenge row id until expires.
func Save(ctx context.Context, st store.Store, id string, v any, expires time.Time) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return st.PutChallenge(ctx, id, data, expires)
}

// Load consumes challenge row id into T. An empty id, a row that is missing,
// expired or already consumed, and a row that does not decode all come back
// as store.ErrNotFound: to a caller they are the same failed ceremony.
func Load[T any](ctx context.Context, st store.Store, id string, now time.Time) (T, error) {
	var v T
	if id == "" {
		return v, store.ErrNotFound
	}
	data, err := st.ConsumeChallenge(ctx, id, now)
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(data, &v); err != nil {
		var zero T
		return zero, store.ErrNotFound
	}
	return v, nil
}
