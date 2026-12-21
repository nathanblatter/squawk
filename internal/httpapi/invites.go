package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/nathanblatter/squawk/internal/clientip"
	"github.com/nathanblatter/squawk/internal/ratelimit"
	"github.com/nathanblatter/squawk/internal/users"
)

// Passkey invites: the product mints a one-time link for a username it
// chooses; whoever opens it registers a passkey on that account and is signed
// in. See internal/users/invites.go for the rules.

func (s *Server) inviteRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/passkey-invites", s.requireService(s.mintPasskeyInvite))
	mux.HandleFunc("DELETE /v1/passkey-invites/{id}", s.requireService(s.revokePasskeyInvite))
	mux.HandleFunc("POST /v1/passkey-invites/redeem", s.requireService(s.redeemPasskeyInvite))
}

// inviteFail maps the invite-specific errors, then defers to userFail.
func (s *Server) inviteFail(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, users.ErrInviteRejected):
		writeJSON(w, 404, map[string]string{"error": "invite_rejected", "detail": "this link is invalid, expired or already used; ask for a new one"})
	case errors.Is(err, users.ErrInvalidTTL):
		writeJSON(w, 400, map[string]string{"error": "invalid_request", "detail": err.Error()})
	default:
		return s.userFail(w, err)
	}
	return true
}

func (s *Server) mintPasskeyInvite(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.callerService(w, r)
	if !ok {
		return
	}
	var in struct {
		Username   string   `json:"username"`
		Name       string   `json:"name"`
		Roles      []string `json:"roles"`
		TTLSeconds int64    `json:"ttl_seconds"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.TTLSeconds < 0 || in.TTLSeconds > int64(users.InviteTTLMax/time.Second) {
		s.inviteFail(w, users.ErrInvalidTTL)
		return
	}
	inv, err := s.Users.MintPasskeyInvite(r.Context(), svc, users.InviteRequest{
		Username: in.Username, Name: in.Name, Roles: in.Roles, TTL: time.Duration(in.TTLSeconds) * time.Second,
	})
	if s.inviteFail(w, err) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 201, map[string]any{
		"id": inv.ID, "token": inv.Token, "expires_at": inv.ExpiresAt.UTC().Format(time.RFC3339), "user": userJSON(inv.User),
	})
}

func (s *Server) revokePasskeyInvite(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.callerService(w, r)
	if !ok {
		return
	}
	if s.inviteFail(w, s.Users.RevokePasskeyInvite(r.Context(), svc, r.PathValue("id"))) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// redeemPasskeyInvite trades a token for WebAuthn creation options. The
// browser runs navigator.credentials.create and the app posts the result to
// POST /v1/users/{user.id}/passkeys/finish?challenge=&name=, which spends the
// invite and, when login_challenge was given here, completes that sign-in.
func (s *Server) redeemPasskeyInvite(w http.ResponseWriter, r *http.Request) {
	svc, ok := s.callerService(w, r)
	if !ok {
		return
	}
	var in struct {
		Token          string `json:"token"`
		LoginChallenge string `json:"login_challenge"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	ipKey := "login:ip:" + clientip.From(r)
	if !s.Limit.Allow(r.Context(), ratelimit.LoginIP, ipKey) {
		tooMany(w, ratelimit.LoginIP)
		return
	}
	if in.LoginChallenge != "" && !s.pendingFor(w, r, svc, in.LoginChallenge) {
		return
	}
	opts, chID, user, err := s.Users.RedeemPasskeyInvite(r.Context(), svc, in.Token, in.LoginChallenge, clientip.From(r))
	if errors.Is(err, users.ErrInviteRejected) {
		s.Limit.Fail(r.Context(), ratelimit.LoginIP, ipKey)
	}
	if s.inviteFail(w, err) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"challenge_id": chID, "options": opts, "user": userJSON(user)})
}
