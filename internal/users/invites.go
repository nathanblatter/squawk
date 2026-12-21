package users

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/nathanblatter/squawk/internal/secrets"
	"github.com/nathanblatter/squawk/internal/store"
)

// Passkey invites ("magic passkey links").
//
// A product whose own admin decides who gets in (a league commissioner, a team
// owner) mints an invite for a username it chooses, puts the returned token in
// a link and delivers it however it likes (text, email, QR). Whoever opens the
// link registers a passkey on that account and is signed in. No email address
// is involved, so the account is a name-based one (identity "username:<key>",
// like a password account that converted to a passkey) and its tokens carry
// preferred_username: the product maps that, or the user id returned at mint
// time, to its own record.
//
// The token is the whole proof, like a password-reset link, so it is random
// (256 bits), stored only as a hash, single use and short lived. Minting again
// for the same username reaches the same account: that is how a product
// re-sends a link or adds a second device.
//
// An invite is kept as a challenge row keyed by the hash of its token: the
// store already makes those expiring and consumable exactly once.

const (
	// InviteTTLDefault is how long an invite lasts when the caller does not say.
	InviteTTLDefault = 7 * 24 * time.Hour
	// InviteTTLMin and InviteTTLMax bound what a caller may ask for.
	InviteTTLMin = 5 * time.Minute
	InviteTTLMax = 30 * 24 * time.Hour

	inviteTokenPrefix = "sqpi_"
	inviteIDPrefix    = "pki_"
	kindPasskeyInvite = "passkey_invite"
)

var (
	// ErrInviteRejected covers every way a token fails: unknown, expired,
	// already used, revoked, or minted for another service. One error, so a
	// caller learns nothing about which.
	ErrInviteRejected = errors.New("users: invite is invalid, expired or already used")
	// ErrInvalidTTL is a ttl outside [InviteTTLMin, InviteTTLMax].
	ErrInvalidTTL = errors.New("users: ttl_seconds must be between 300 and 2592000")
)

// PasskeyInvite is what minting returns. Token is shown once and never stored.
type PasskeyInvite struct {
	ID        string
	Token     string
	ExpiresAt time.Time
	User      store.User
}

// InviteRequest is the product's ask: who the link is for.
type InviteRequest struct {
	Username string        // the product's own handle for this person; unique per service
	Name     string        // display name for a new account; ignored when the account exists
	Roles    []string      // roles for a new account; nil = the service's default roles
	TTL      time.Duration // 0 = InviteTTLDefault
}

func inviteID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return inviteIDPrefix + secrets.B64(sum[:])
}

// MintPasskeyInvite finds or creates the name-based passkey account for
// in.Username and returns a one-time token that lets its holder register a
// passkey on it. It works on open and invite-only pools alike: on a closed
// pool this is the product's own way to let someone in (DECIDED, Nathan,
// 2026-12-17), and every mint is audited.
func (u *Users) MintPasskeyInvite(ctx context.Context, svc store.Service, in InviteRequest) (PasskeyInvite, error) {
	if svc.LoginURL == "" {
		return PasskeyInvite{}, ErrNotUserPool
	}
	if _, err := u.webauthnFor(svc); err != nil {
		return PasskeyInvite{}, err
	}
	ttl := in.TTL
	if ttl == 0 {
		ttl = InviteTTLDefault
	}
	if ttl < InviteTTLMin || ttl > InviteTTLMax {
		return PasskeyInvite{}, ErrInvalidTTL
	}
	display, key, err := normalizeUsername(in.Username)
	if err != nil {
		return PasskeyInvite{}, err
	}
	user, err := u.Store.GetUserByIdentity(ctx, svc.ID, usernameIdentity+key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if user, err = u.newInvitedUser(ctx, svc, display, key, in); err != nil {
			return PasskeyInvite{}, err
		}
	case err != nil:
		return PasskeyInvite{}, err
	case user.Method != MethodPasskey:
		// A password account is upgraded by its owner signing in, never by a link.
		return PasskeyInvite{}, ErrWrongMethod
	case user.Status != "active":
		return PasskeyInvite{}, ErrDisabled
	}
	token := inviteTokenPrefix + secrets.Token()
	id := inviteID(token)
	expires := u.Now().Add(ttl)
	if err := u.putChallenge(ctx, id, challengeData{Kind: kindPasskeyInvite, ServiceID: svc.ID, UserID: user.ID, Expires: expires}, expires); err != nil {
		return PasskeyInvite{}, err
	}
	u.audit(ctx, "user.invite.mint", svc.ID, user.ID, "username="+display+" expires="+expires.UTC().Format(time.RFC3339), "")
	return PasskeyInvite{ID: id, Token: token, ExpiresAt: expires, User: user}, nil
}

func (u *Users) newInvitedUser(ctx context.Context, svc store.Service, display, key string, in InviteRequest) (store.User, error) {
	roles := append([]string(nil), svc.DefaultRoles...)
	if in.Roles != nil {
		for _, r := range in.Roles {
			if _, ok := svc.Roles[r]; !ok {
				return store.User{}, ErrInvalidRole
			}
		}
		roles = append([]string(nil), in.Roles...)
	}
	user := store.User{
		ID: "usr_" + secrets.Base32(16), ServiceID: svc.ID, Method: MethodPasskey, Identity: usernameIdentity + key,
		Username: display, Name: strings.TrimSpace(in.Name), Roles: roles, Status: "active", CreatedAt: u.Now(),
		EmailVerified: true, // a name-only account has nothing to verify; the product vouches for who holds the link
	}
	if err := u.Store.CreateUser(ctx, user); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return store.User{}, ErrIdentityTaken
		}
		return store.User{}, err
	}
	u.audit(ctx, "user.create", svc.ID, user.ID, "method=passkey invited username="+display, "")
	return user, nil
}

// RevokePasskeyInvite kills an unused invite by the id returned at mint time.
// ErrInviteRejected when there is nothing to revoke.
func (u *Users) RevokePasskeyInvite(ctx context.Context, svc store.Service, id string) error {
	if !strings.HasPrefix(id, inviteIDPrefix) {
		return ErrInviteRejected
	}
	ch, err := u.takeInvite(ctx, svc, id)
	if err != nil {
		return err
	}
	u.audit(ctx, "user.invite.revoke", svc.ID, ch.UserID, "", "")
	return nil
}

// takeInvite consumes the invite row. A row that turns out to belong to
// another service is put back untouched.
func (u *Users) takeInvite(ctx context.Context, svc store.Service, id string) (challengeData, error) {
	ch, err := u.loadChallenge(ctx, id)
	if errors.Is(err, ErrCeremony) {
		return challengeData{}, ErrInviteRejected
	}
	if err != nil {
		return challengeData{}, err
	}
	if ch.Kind != kindPasskeyInvite || ch.ServiceID != svc.ID {
		if err := u.putChallenge(ctx, id, ch, ch.Expires); err != nil {
			return challengeData{}, err
		}
		return challengeData{}, ErrInviteRejected
	}
	return ch, nil
}

// RedeemPasskeyInvite checks a token and returns WebAuthn creation options
// for the invited account. The invite is only spent when the registration
// succeeds (FinishRegisterPasskey), so a cancelled Face ID prompt does not
// burn the link. authzID, when set, is a parked authorization that a
// successful registration also completes: open link, one prompt, signed in.
func (u *Users) RedeemPasskeyInvite(ctx context.Context, svc store.Service, token, authzID, ip string) (*protocol.CredentialCreation, string, store.User, error) {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, inviteTokenPrefix) {
		u.audit(ctx, "user.invite.denied", svc.ID, "", "malformed token", ip)
		return nil, "", store.User{}, ErrInviteRejected
	}
	id := inviteID(token)
	ch, err := u.takeInvite(ctx, svc, id)
	if err != nil {
		if errors.Is(err, ErrInviteRejected) {
			u.audit(ctx, "user.invite.denied", svc.ID, "", "unknown, expired or used", ip)
		}
		return nil, "", store.User{}, err
	}
	// Not spent yet: put it back with its original expiry.
	if err := u.putChallenge(ctx, id, ch, ch.Expires); err != nil {
		return nil, "", store.User{}, err
	}
	user, err := u.Get(ctx, svc.ID, ch.UserID)
	if errors.Is(err, ErrUserNotFound) {
		return nil, "", store.User{}, ErrInviteRejected // the account was deleted after the mint
	}
	if err != nil {
		return nil, "", store.User{}, err
	}
	if user.Status != "active" {
		u.audit(ctx, "user.login_denied", svc.ID, user.ID, "invite disabled", ip)
		return nil, "", store.User{}, ErrDisabled
	}
	opts, regID, err := u.beginRegisterFor(ctx, svc, user, authzID, id)
	if err != nil {
		return nil, "", store.User{}, err
	}
	return opts, regID, user, nil
}
