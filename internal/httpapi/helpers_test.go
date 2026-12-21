package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nathanblatter/squawk/internal/core"
	"github.com/nathanblatter/squawk/internal/oauth"
	"github.com/nathanblatter/squawk/internal/ratelimit"
	"github.com/nathanblatter/squawk/internal/store"
)

func quietServer() *Server {
	mem := store.NewMemory()
	return &Server{Limit: ratelimit.New(mem), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// answer decodes a JSON response; non-string values are dropped.
func answer(t *testing.T, rec *httptest.ResponseRecorder) (int, map[string]string) {
	t.Helper()
	raw := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatalf("non-json body: %s", rec.Body)
		}
	}
	body := map[string]string{}
	for k, v := range raw {
		if s, ok := v.(string); ok {
			body[k] = s
		}
	}
	return rec.Code, body
}

// The status and error code for every core error are part of the admin API;
// this pins the table the handlers share.
func TestCoreFail(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   string
		detail bool
	}{
		{core.ErrServiceNotFound, 404, "not_found", false},
		{core.ErrInvalidName, 400, "invalid_request", true},
		{core.ErrInvalidSlug, 400, "invalid_request", true},
		{core.ErrInvalidResource, 400, "invalid_request", true},
		{core.ErrInvalidScope, 400, "invalid_request", true},
		{core.ErrInvalidRole, 400, "invalid_request", true},
		{core.ErrInvalidLogin, 400, "invalid_request", true},
		{core.ErrSlugTaken, 409, "slug_taken", false},
		{core.ErrResourceTaken, 409, "resource_taken", false},
		{fmt.Errorf("wrapped: %w", core.ErrServiceNotFound), 404, "not_found", false},
		{errors.New("dynamo is down"), 500, "server_error", false},
		// Credential errors are answered by their own handlers, never here.
		{core.ErrCredentialInvalid, 500, "server_error", false},
	}
	s := quietServer()
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		if !s.coreFail(rec, tt.err) {
			t.Fatalf("%v: coreFail wrote nothing", tt.err)
		}
		status, body := answer(t, rec)
		if status != tt.status || body["error"] != tt.code {
			t.Errorf("%v: got %d %q, want %d %q", tt.err, status, body["error"], tt.status, tt.code)
		}
		if tt.detail && body["detail"] != tt.err.Error() {
			t.Errorf("%v: detail = %q", tt.err, body["detail"])
		}
		if !tt.detail && body["detail"] != "" {
			t.Errorf("%v: unexpected detail %q", tt.err, body["detail"])
		}
	}
	rec := httptest.NewRecorder()
	if s.coreFail(rec, nil) || rec.Body.Len() != 0 {
		t.Fatal("coreFail(nil) must write nothing")
	}
}

// completeFail is shared by every sign-in finish, the owner's included.
func TestCompleteFail(t *testing.T) {
	s := quietServer()
	tests := []struct {
		err    error
		status int
		code   string
	}{
		{store.ErrNotFound, 404, "not_found"},
		{oauth.ErrNotMember, 403, "not_a_member"},
		{&oauth.Error{Code: "invalid_request", Description: "login_challenge belongs to another service", Status: 400}, 400, "invalid_request"},
		{errors.New("dynamo is down"), 500, "server_error"},
	}
	for _, tt := range tests {
		rec := httptest.NewRecorder()
		if !s.completeFail(rec, tt.err) {
			t.Fatalf("%v: wrote nothing", tt.err)
		}
		if status, body := answer(t, rec); status != tt.status || body["error"] != tt.code {
			t.Errorf("%v: got %d %q, want %d %q", tt.err, status, body["error"], tt.status, tt.code)
		}
	}
	rec := httptest.NewRecorder()
	s.completeFail(rec, store.ErrNotFound)
	if _, body := answer(t, rec); body["detail"] != "login_challenge expired; start over" {
		t.Errorf("not-found detail = %q", body["detail"])
	}
}

func TestPageLimit(t *testing.T) {
	for query, want := range map[string]int{"": 50, "limit=1": 1, "limit=200": 200, "limit=201": 50, "limit=0": 50, "limit=-3": 50, "limit=abc": 50} {
		r := httptest.NewRequest(http.MethodGet, "/v1/users?"+query, nil)
		if got := pageLimit(r); got != want {
			t.Errorf("pageLimit(%q) = %d, want %d", query, got, want)
		}
	}
}

// sendCode: both caps are checked before anything is sent, a failed send
// counts against neither, a successful one against both.
func TestSendCodeCaps(t *testing.T) {
	s := quietServer()
	sent := 0
	send := func(fail bool) (int, map[string]string) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1/login/email/begin", nil)
		r.RemoteAddr = "198.51.100.7:1234"
		s.sendCode(rec, r, "email:send:a@x.test", func(ip string) (string, error) {
			if ip != "198.51.100.7" {
				t.Fatalf("send got ip %q", ip)
			}
			if fail {
				return "", errors.New("queue down")
			}
			sent++
			return "challenge", nil
		})
		return answer(t, rec)
	}
	for i := 0; i < 3; i++ {
		if status, _ := send(true); status != 500 {
			t.Fatalf("failed send: %d", status)
		}
	}
	for i := 0; i < ratelimit.EmailSend.Limit; i++ {
		if status, body := send(false); status != 200 || body["challenge_id"] != "challenge" {
			t.Fatalf("send %d: %d %v", i, status, body)
		}
	}
	if status, body := send(false); status != 429 || body["error"] != "too_many_attempts" {
		t.Fatalf("over the per-address cap: %d %v", status, body)
	}
	if sent != ratelimit.EmailSend.Limit {
		t.Fatalf("sent %d, want %d", sent, ratelimit.EmailSend.Limit)
	}
	// The per-IP cap trips across different addresses.
	s = quietServer()
	for i := 0; i <= ratelimit.EmailSendIP.Limit; i++ {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/v1/login/email/begin", nil)
		r.RemoteAddr = "198.51.100.7:1234"
		s.sendCode(rec, r, fmt.Sprintf("email:send:%d@x.test", i), func(string) (string, error) { return "c", nil })
		want := 200
		if i == ratelimit.EmailSendIP.Limit {
			want = 429
		}
		if rec.Code != want {
			t.Fatalf("send %d from one address: %d, want %d", i, rec.Code, want)
		}
	}
}
