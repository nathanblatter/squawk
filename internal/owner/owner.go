// Package owner is Nathan's cross-tenant identity: the single account that
// administers Squawk. It authenticates with passkeys (WebAuthn) and
// holds short console sessions. Everything here is single-owner by design;
// per-product users live elsewhere.
package owner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nathanblatter/squawk/internal/clientip"
	"github.com/nathanblatter/squawk/internal/store"
)

const (
	// SessionTTL is how long a console sign-in lasts (Nathan, 2026-10-15: 1 hour).
	SessionTTL = time.Hour
	// ChallengeTTL bounds a WebAuthn ceremony.
	ChallengeTTL = 5 * time.Minute
	// StepUpWindow is how recent a passkey assertion must be for a sensitive
	// action (auth-service-17).
	StepUpWindow = 5 * time.Minute
)

var (
	ErrNoPasskeys      = errors.New("owner: no passkeys registered")
	ErrCeremony        = errors.New("owner: ceremony failed")
	ErrSessionInvalid  = errors.New("owner: session invalid")
	ErrPasskeyNotFound = errors.New("owner: passkey not found")
	ErrRecoveryInvalid = errors.New("owner: recovery code invalid or used")
	ErrNoOrigins       = errors.New("owner: service has no origins configured")
)

// RecoveryCodeCount is how many codes a set contains.
const RecoveryCodeCount = 10

// Owner wires WebAuthn to the store.
type Owner struct {
	Store store.Store
	// WA is the console's relying party: RPID plus the issuer origin.
	WA  *webauthn.WebAuthn
	Now func() time.Time
	Log *slog.Logger

	rpID string
	mu   sync.Mutex
	// was caches relying parties for owner sign-in on product login pages,
	// keyed by their origin list. Same RP ID, different allowed origins.
	was map[string]*webauthn.WebAuthn
}

// New configures WebAuthn for the issuer URL. The RP ID is the issuer's
// parent domain (see RPIDFor) so the owner's passkeys are usable from every
// product on a sibling host; the console itself only accepts the issuer origin.
func New(st store.Store, issuer string) (*Owner, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("owner: issuer %q is not a URL", issuer)
	}
	rpID := RPIDFor(u.Hostname())
	wa, err := newRP(rpID, []string{u.Scheme + "://" + u.Host})
	if err != nil {
		return nil, err
	}
	return &Owner{Store: st, WA: wa, Now: time.Now, Log: slog.Default(), rpID: rpID, was: map[string]*webauthn.WebAuthn{}}, nil
}

// RPIDFor picks the WebAuthn RP ID for an issuer host. A subdomain issuer
// (squawk.nathanblatter.com) yields its parent (nathanblatter.com) so a passkey
// registered in the console also asserts on the products' login pages, which
// all live under the same parent. Two-label hosts, IPs and localhost are
// used as they are. Nathan, 2026-10-16: one owner passkey for every service.
func RPIDFor(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	if parts := strings.Split(host, "."); len(parts) >= 3 {
		return strings.Join(parts[1:], ".")
	}
	return host
}

// RPID is the relying party id the owner's passkeys are bound to.
func (o *Owner) RPID() string { return o.rpID }

func newRP(rpID string, origins []string) (*webauthn.WebAuthn, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpID + " owner",
		RPOrigins:     origins,
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: ChallengeTTL, TimeoutUVD: ChallengeTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: ChallengeTTL, TimeoutUVD: ChallengeTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("owner: webauthn config: %w", err)
	}
	return wa, nil
}

// rpFor returns the relying party that accepts assertions from a product's
// login page: the owner's RP ID with that service's origins.
func (o *Owner) rpFor(svc store.Service) (*webauthn.WebAuthn, error) {
	if len(svc.Origins) == 0 {
		return nil, ErrNoOrigins
	}
	key := strings.Join(svc.Origins, ",")
	o.mu.Lock()
	defer o.mu.Unlock()
	if wa, ok := o.was[key]; ok {
		return wa, nil
	}
	wa, err := newRP(o.rpID, svc.Origins)
	if err != nil {
		return nil, err
	}
	if o.was == nil {
		o.was = map[string]*webauthn.WebAuthn{}
	}
	o.was[key] = wa
	return wa, nil
}

// user adapts the owner to webauthn.User. The handle is a fixed opaque value:
// there is exactly one owner.
type user struct{ creds []webauthn.Credential }

var ownerHandle = func() []byte { h := sha256.Sum256([]byte("auth-service owner")); return h[:] }()

func (user) WebAuthnID() []byte                           { return ownerHandle }
func (user) WebAuthnName() string                         { return "owner" }
func (user) WebAuthnDisplayName() string                  { return "Owner" }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (o *Owner) loadUser(ctx context.Context) (user, []store.Passkey, error) {
	keys, err := o.Store.ListPasskeys(ctx)
	if err != nil {
		return user{}, nil, err
	}
	u := user{creds: make([]webauthn.Credential, 0, len(keys))}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Data, &c); err != nil {
			return user{}, nil, fmt.Errorf("owner: corrupt passkey %s: %w", k.ID, err)
		}
		u.creds = append(u.creds, c)
	}
	return u, keys, nil
}

// HasPasskeys reports whether setup has happened.
func (o *Owner) HasPasskeys(ctx context.Context) (bool, error) {
	keys, err := o.Store.ListPasskeys(ctx)
	return len(keys) > 0, err
}

// ListPasskeys returns the registered passkeys without their key material.
func (o *Owner) ListPasskeys(ctx context.Context) ([]store.Passkey, error) {
	keys, err := o.Store.ListPasskeys(ctx)
	for i := range keys {
		keys[i].Data = nil
	}
	return keys, err
}

// BeginRegistration starts adding a passkey. It returns the browser options and
// the challenge id the client must echo back to FinishRegistration.
func (o *Owner) BeginRegistration(ctx context.Context) (*protocol.CredentialCreation, string, error) {
	u, _, err := o.loadUser(ctx)
	if err != nil {
		return nil, "", err
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(u.creds))
	for _, c := range u.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, sess, err := o.WA.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		}),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		return nil, "", err
	}
	id, err := o.saveChallenge(ctx, sess)
	return opts, id, err
}

// FinishRegistration verifies the attestation and stores the passkey.
func (o *Owner) FinishRegistration(ctx context.Context, challengeID, name string, r *http.Request) (store.Passkey, error) {
	sess, err := o.loadChallenge(ctx, challengeID)
	if err != nil {
		return store.Passkey{}, err
	}
	u, _, err := o.loadUser(ctx)
	if err != nil {
		return store.Passkey{}, err
	}
	cred, err := o.WA.FinishRegistration(u, sess, r)
	if err != nil {
		o.Log.Warn("passkey registration failed", "err", err)
		return store.Passkey{}, ErrCeremony
	}
	data, err := json.Marshal(cred)
	if err != nil {
		return store.Passkey{}, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	pk := store.Passkey{ID: b64(cred.ID), Name: name, CreatedAt: o.Now(), Data: data}
	if err := o.Store.PutPasskey(ctx, pk); err != nil {
		return store.Passkey{}, err
	}
	o.audit(ctx, "passkey.register", "pk="+pk.ID+" name="+name, clientip.From(r))
	pk.Data = nil
	return pk, nil
}

// BeginLogin starts a discoverable (usernameless) passkey sign-in.
func (o *Owner) BeginLogin(ctx context.Context) (*protocol.CredentialAssertion, string, error) {
	has, err := o.HasPasskeys(ctx)
	if err != nil {
		return nil, "", err
	}
	if !has {
		return nil, "", ErrNoPasskeys
	}
	opts, sess, err := o.WA.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	id, err := o.saveChallenge(ctx, sess)
	return opts, id, err
}

// FinishLogin verifies the assertion and opens a session. The returned token
// is the cookie value; only its hash is stored.
func (o *Owner) FinishLogin(ctx context.Context, challengeID string, r *http.Request) (token string, expires time.Time, err error) {
	ip := clientip.From(r)
	sess, err := o.loadChallenge(ctx, challengeID)
	if err != nil {
		return "", time.Time{}, err
	}
	pk, err := o.verifyAssertion(ctx, o.WA, sess, r, "owner.login_denied")
	if err != nil {
		return "", time.Time{}, err
	}
	token, expires, err = o.openSession(ctx, "passkey", ip)
	if err != nil {
		return "", time.Time{}, err
	}
	o.audit(ctx, "owner.login", "pk="+pk, ip)
	return token, expires, nil
}

// verifyAssertion checks a discoverable-login assertion against the owner's
// passkeys with the given relying party, persists the sign counter and
// returns the passkey id. Failures are audited under deniedKind.
func (o *Owner) verifyAssertion(ctx context.Context, wa *webauthn.WebAuthn, sess webauthn.SessionData, r *http.Request, deniedKind string) (string, error) {
	ip := clientip.From(r)
	u, keys, err := o.loadUser(ctx)
	if err != nil {
		return "", err
	}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		if string(userHandle) != string(ownerHandle) {
			return nil, errors.New("unknown user handle")
		}
		for _, c := range u.creds {
			if string(c.ID) == string(rawID) {
				return u, nil
			}
		}
		return nil, errors.New("unknown credential")
	}
	cred, err := wa.FinishDiscoverableLogin(handler, sess, r)
	if err != nil {
		o.audit(ctx, deniedKind, "webauthn: "+err.Error(), ip)
		return "", ErrCeremony
	}
	if cred.Authenticator.CloneWarning {
		o.audit(ctx, deniedKind, "clone warning on pk="+b64(cred.ID), ip)
		return "", ErrCeremony
	}
	for _, k := range keys {
		if k.ID == b64(cred.ID) {
			data, err := json.Marshal(cred)
			if err != nil {
				return "", err
			}
			k.Data = data
			if err := o.Store.UpdatePasskey(ctx, k); err != nil {
				return "", err
			}
		}
	}
	return b64(cred.ID), nil
}

// ── owner sign-in on a product's login page ────────────────────────────────

// BeginLoginFor starts an owner passkey assertion that a product's login page
// will run for the parked authorization authzID. The options carry the
// owner's RP ID; the service's origins are what the assertion must come from.
func (o *Owner) BeginLoginFor(ctx context.Context, svc store.Service, authzID string) (*protocol.CredentialAssertion, string, error) {
	if authzID == "" {
		return nil, "", ErrCeremony
	}
	wa, err := o.rpFor(svc)
	if err != nil {
		return nil, "", err
	}
	has, err := o.HasPasskeys(ctx)
	if err != nil {
		return nil, "", err
	}
	if !has {
		return nil, "", ErrNoPasskeys
	}
	opts, sess, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, "", err
	}
	id, err := o.saveChallengeFor(ctx, challenge{Session: sess, ServiceID: svc.ID, AuthzID: authzID})
	return opts, id, err
}

// FinishLoginFor verifies the assertion from the product's page and returns
// the authorization id the ceremony was started for. It opens no console
// session: the caller completes the OAuth request as the owner instead.
func (o *Owner) FinishLoginFor(ctx context.Context, svc store.Service, challengeID string, r *http.Request) (string, error) {
	ch, err := o.loadChallengeFor(ctx, challengeID)
	if err != nil {
		return "", err
	}
	if ch.ServiceID != svc.ID || ch.AuthzID == "" || ch.Session == nil {
		return "", ErrCeremony
	}
	wa, err := o.rpFor(svc)
	if err != nil {
		return "", err
	}
	pk, err := o.verifyAssertion(ctx, wa, *ch.Session, r, "owner.login_denied")
	if err != nil {
		return "", err
	}
	o.audit(ctx, "owner.login", "pk="+pk+" service="+svc.ID, clientip.From(r))
	return ch.AuthzID, nil
}

func (o *Owner) openSession(ctx context.Context, method, ip string) (string, time.Time, error) {
	token := randomToken()
	now := o.Now()
	expires := now.Add(SessionTTL)
	sess := store.Session{Hash: hash(token), CreatedAt: now, ExpiresAt: expires, IP: ip, Method: method}
	if method == "passkey" {
		sess.VerifiedAt = now // a login is itself a fresh assertion
	}
	err := o.Store.PutSession(ctx, sess)
	return token, expires, err
}

// ── step-up (auth-service-17) ──────────────────────────────────────────────

// Fresh reports whether the session's last passkey assertion is recent
// enough for a sensitive action.
func (o *Owner) Fresh(s store.Session) bool {
	return s.Method == "passkey" && !s.VerifiedAt.IsZero() && o.Now().Sub(s.VerifiedAt) <= StepUpWindow
}

// BeginStepUp starts a passkey re-verification for an existing session.
func (o *Owner) BeginStepUp(ctx context.Context) (*protocol.CredentialAssertion, string, error) {
	return o.BeginLogin(ctx)
}

// FinishStepUp verifies the assertion and refreshes the session's VerifiedAt.
func (o *Owner) FinishStepUp(ctx context.Context, challengeID, sessionToken string, r *http.Request) error {
	ip := clientip.From(r)
	sess, err := o.loadChallenge(ctx, challengeID)
	if err != nil {
		return err
	}
	pk, err := o.verifyAssertion(ctx, o.WA, sess, r, "owner.stepup_denied")
	if err != nil {
		return err
	}
	if err := o.Store.TouchSessionVerified(ctx, hash(sessionToken), o.Now()); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrSessionInvalid
		}
		return err
	}
	o.audit(ctx, "owner.stepup", "pk="+pk, ip)
	return nil
}

// ── recovery codes (auth-service-4) ────────────────────────────────────────

// RecoveryStatus summarises the current code set without revealing it.
type RecoveryStatus struct {
	Total     int
	Remaining int
	CreatedAt *time.Time
}

// RecoveryStatus reports how many codes exist and are unused.
func (o *Owner) RecoveryStatus(ctx context.Context) (RecoveryStatus, error) {
	codes, err := o.Store.ListRecoveryCodes(ctx)
	if err != nil {
		return RecoveryStatus{}, err
	}
	st := RecoveryStatus{Total: len(codes)}
	for _, c := range codes {
		if c.UsedAt == nil {
			st.Remaining++
		}
		if st.CreatedAt == nil {
			t := c.CreatedAt
			st.CreatedAt = &t
		}
	}
	return st, nil
}

// GenerateRecoveryCodes replaces the owner's codes with a fresh set and
// returns the plain codes exactly once. Format: four groups of four base32
// characters (80 bits), easy to read back from paper.
func (o *Owner) GenerateRecoveryCodes(ctx context.Context, ip string) ([]string, error) {
	codes := make([]string, 0, RecoveryCodeCount)
	hashes := make([]string, 0, RecoveryCodeCount)
	for len(codes) < RecoveryCodeCount {
		c := recoveryCode()
		codes = append(codes, c)
		hashes = append(hashes, hash(normalizeRecovery(c)))
	}
	if err := o.Store.ReplaceRecoveryCodes(ctx, hashes, o.Now()); err != nil {
		return nil, err
	}
	o.audit(ctx, "recovery.generate", fmt.Sprintf("count=%d", len(codes)), ip)
	return codes, nil
}

// RecoverLogin opens a "recovery" session from an unused code. Such a session
// can manage passkeys (register a replacement) but cannot approve connectors.
func (o *Owner) RecoverLogin(ctx context.Context, code, ip string) (token string, expires time.Time, err error) {
	norm := normalizeRecovery(code)
	if len(norm) != 16 {
		o.audit(ctx, "recovery.denied", "malformed code", ip)
		return "", time.Time{}, ErrRecoveryInvalid
	}
	err = o.Store.ConsumeRecoveryCode(ctx, hash(norm), o.Now())
	if errors.Is(err, store.ErrNotFound) {
		o.audit(ctx, "recovery.denied", "unknown or used code", ip)
		return "", time.Time{}, ErrRecoveryInvalid
	}
	if err != nil {
		return "", time.Time{}, err
	}
	token, expires, err = o.openSession(ctx, "recovery", ip)
	if err != nil {
		return "", time.Time{}, err
	}
	o.audit(ctx, "recovery.login", "", ip)
	return token, expires, nil
}

// recoveryCode draws 80 bits as 16 lowercase base32 chars, grouped by 4.
func recoveryCode() string {
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("owner: crypto/rand failed: %v", err))
	}
	raw := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
	return raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
}

// normalizeRecovery strips separators and case so a hand-typed code matches.
func normalizeRecovery(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '2' && r <= '7' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

// ValidateSession resolves a cookie value to a live session. Sessions opened
// before the owner's "log out everywhere" instant are dead even if unexpired.
func (o *Owner) ValidateSession(ctx context.Context, token string) (store.Session, error) {
	if token == "" {
		return store.Session{}, ErrSessionInvalid
	}
	s, err := o.Store.GetSession(ctx, hash(token), o.Now())
	if errors.Is(err, store.ErrNotFound) {
		return store.Session{}, ErrSessionInvalid
	}
	if err != nil {
		return store.Session{}, err
	}
	nb, err := o.Store.GetOwnerNotBefore(ctx)
	if err != nil {
		return store.Session{}, err
	}
	if !nb.IsZero() && s.CreatedAt.Before(nb) {
		return store.Session{}, ErrSessionInvalid
	}
	return s, nil
}

// LogoutEverywhere invalidates every console session and every connector
// refresh token issued to the owner before now (auth-service-11). Access
// JWTs already issued stay valid until they expire (at most 1 hour).
func (o *Owner) LogoutEverywhere(ctx context.Context, ip string) error {
	if err := o.Store.SetOwnerNotBefore(ctx, o.Now()); err != nil {
		return err
	}
	o.audit(ctx, "owner.logout_everywhere", "", ip)
	return nil
}

// Logout ends a session. Unknown tokens are a no-op.
func (o *Owner) Logout(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	return o.Store.DeleteSession(ctx, hash(token))
}

// challenge is what a CHALLENGE# row holds for the owner: the WebAuthn session
// and, for a sign-in started from a product's login page, which service and
// parked authorization it belongs to. Console ceremonies leave those empty,
// so a challenge minted for a product can never open a console session.
type challenge struct {
	Session   *webauthn.SessionData `json:"session"`
	ServiceID string                `json:"service_id,omitempty"`
	AuthzID   string                `json:"authz_id,omitempty"`
}

func (o *Owner) saveChallenge(ctx context.Context, sess *webauthn.SessionData) (string, error) {
	return o.saveChallengeFor(ctx, challenge{Session: sess})
}

func (o *Owner) saveChallengeFor(ctx context.Context, ch challenge) (string, error) {
	data, err := json.Marshal(ch)
	if err != nil {
		return "", err
	}
	id := randomToken()
	return id, o.Store.PutChallenge(ctx, id, data, o.Now().Add(ChallengeTTL))
}

// loadChallenge consumes a console ceremony's challenge.
func (o *Owner) loadChallenge(ctx context.Context, id string) (webauthn.SessionData, error) {
	ch, err := o.loadChallengeFor(ctx, id)
	if err != nil {
		return webauthn.SessionData{}, err
	}
	if ch.ServiceID != "" || ch.Session == nil {
		return webauthn.SessionData{}, ErrCeremony
	}
	return *ch.Session, nil
}

func (o *Owner) loadChallengeFor(ctx context.Context, id string) (challenge, error) {
	if id == "" {
		return challenge{}, ErrCeremony
	}
	data, err := o.Store.ConsumeChallenge(ctx, id, o.Now())
	if errors.Is(err, store.ErrNotFound) {
		return challenge{}, ErrCeremony
	}
	if err != nil {
		return challenge{}, err
	}
	var ch challenge
	if err := json.Unmarshal(data, &ch); err != nil {
		return challenge{}, ErrCeremony
	}
	return ch, nil
}

func (o *Owner) audit(ctx context.Context, kind, detail, ip string) {
	e := store.AuditEvent{At: o.Now(), Kind: kind, Actor: "owner", Detail: detail, IP: ip}
	if err := o.Store.AppendAudit(ctx, e); err != nil {
		o.Log.Error("audit write failed", "kind", kind, "err", err)
	}
}

func hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("owner: crypto/rand failed: %v", err))
	}
	return b64(b[:])
}
