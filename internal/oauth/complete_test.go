package oauth

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nathanblatter/squawk/internal/secrets"
	"github.com/nathanblatter/squawk/internal/store"
)

// These tests pin what finishing a parked authorization does, path by path:
// the error returned, whether the request is consumed, the code row that is
// stored, the redirect, and the exact audit entries. They hold for every way
// a request is finished (user sign-in, owner console approval, owner sign-in
// on a product page, denial).

// faultStore fails chosen writes; everything else reaches the real store.
type faultStore struct {
	store.Store
	deleteAuthzErr error
	createCodeErr  error
	codesCreated   int
}

func (f *faultStore) DeleteAuthzRequest(ctx context.Context, id string) error {
	if f.deleteAuthzErr != nil {
		return f.deleteAuthzErr
	}
	return f.Store.DeleteAuthzRequest(ctx, id)
}

func (f *faultStore) CreateCode(ctx context.Context, hash string, c store.Code) error {
	if f.createCodeErr != nil {
		return f.createCodeErr
	}
	f.codesCreated++
	return f.Store.CreateCode(ctx, hash, c)
}

type completeFixture struct {
	s      *Server
	mem    *store.Memory
	fault  *faultStore
	svc    store.Service
	client store.OAuthClient
	user   store.User
	now    time.Time
	chal   string
}

func newCompleteFixture(t *testing.T) *completeFixture {
	t.Helper()
	s, mem, svc := newServer(t)
	ctx := context.Background()
	if err := mem.UpdateServiceLogin(ctx, svc.ID, "https://finforge.test/login", "finforge.test", []string{"https://finforge.test"}, []string{"viewer"}, true); err != nil {
		t.Fatal(err)
	}
	c, _, err := s.Register(ctx, RegisterRequest{RedirectURIs: []string{"https://finforge.test/cb?keep=1"}, ClientName: "web", TokenEndpointAuthMethod: "none"}, "reg-ip")
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{ID: "u1", ServiceID: svc.ID, Method: "google", Identity: "google:1", Email: "u@x.test", Roles: []string{"viewer"}, Status: "active", CreatedAt: s.Now()}
	if err := mem.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	for _, o := range []store.Org{
		{ID: "org_1", ServiceID: svc.ID, Name: "Practice", Status: "active", CreatedAt: s.Now()},
		{ID: "org_2", ServiceID: svc.ID, Name: "Clinic", Status: "active", CreatedAt: s.Now()},
	} {
		if err := mem.CreateOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := mem.PutOrgMember(ctx, store.OrgMember{ServiceID: svc.ID, OrgID: "org_1", UserID: user.ID, Role: OrgRoleMember, CreatedAt: s.Now()}); err != nil {
		t.Fatal(err)
	}
	_, chal := pkce()
	f := &completeFixture{s: s, mem: mem, svc: svc, client: c, user: user, now: s.Now(), chal: chal}
	f.fault = &faultStore{Store: mem}
	s.Store = f.fault
	return f
}

// park files an authorization request and returns its id.
func (f *completeFixture) park(t *testing.T, scope, org string) string {
	t.Helper()
	out, err := f.s.BeginAuthorize(context.Background(), AuthzParams{ClientID: f.client.ID, RedirectURI: "https://finforge.test/cb?keep=1",
		ResponseType: "code", State: "st 1", Scope: scope, Challenge: f.chal, Method: "S256", Resource: "https://finforge.test/mcp", Org: org}, "begin-ip")
	if err != nil || out.Err != nil {
		t.Fatalf("park: %+v %v", out, err)
	}
	u, _ := url.Parse(out.ApproveURL)
	id := u.Query().Get("login_challenge")
	if id == "" {
		t.Fatalf("park: no login_challenge in %s", out.ApproveURL)
	}
	return id
}

// auditFrom returns the audit entries written after mark.
func (f *completeFixture) auditFrom(mark int) []store.AuditEvent {
	return append([]store.AuditEvent(nil), f.mem.Audit[mark:]...)
}

func (f *completeFixture) pending(t *testing.T, id string, want bool) {
	t.Helper()
	_, err := f.mem.GetAuthzRequest(context.Background(), id, f.s.Now())
	if want && err != nil {
		t.Fatalf("request must still be pending: %v", err)
	}
	if !want && !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("request must be consumed: %v", err)
	}
}

// finisher is one way of finishing a parked request with a code.
type finisher struct {
	name    string
	run     func(f *completeFixture, id, ip string) (string, error)
	subject string // the code's subject
	actor   string // the audit entry's actor
	via     string // audit detail suffix before the org part
	orgRole string // role stamped for org_1
}

func finishers() []finisher {
	return []finisher{
		{name: "user", subject: "usr:u1", actor: "usr:u1", via: "", orgRole: OrgRoleMember,
			run: func(f *completeFixture, id, ip string) (string, error) {
				return f.s.CompleteForUser(context.Background(), id, f.user, []string{"read", "write"}, ip)
			}},
		{name: "owner console", subject: "owner", actor: "owner", via: " via=console", orgRole: OrgRoleAdmin,
			run: func(f *completeFixture, id, ip string) (string, error) {
				return f.s.Approve(context.Background(), id, ip)
			}},
		{name: "owner login", subject: "owner", actor: "owner", via: " via=login", orgRole: OrgRoleAdmin,
			run: func(f *completeFixture, id, ip string) (string, error) {
				return f.s.CompleteForOwner(context.Background(), id, ip)
			}},
	}
}

func TestCompleteIssuesCode(t *testing.T) {
	for _, fin := range finishers() {
		for _, org := range []string{"", "org_1"} {
			t.Run(fin.name+"/org="+org, func(t *testing.T) {
				f := newCompleteFixture(t)
				id := f.park(t, "read write", org)
				mark := len(f.mem.Audit)
				loc, err := fin.run(f, id, "9.9.9.9")
				if err != nil {
					t.Fatal(err)
				}
				f.pending(t, id, false)

				// Redirect: the registered URI with its own query kept, plus code and state.
				u, err := url.Parse(loc)
				if err != nil {
					t.Fatal(err)
				}
				q := u.Query()
				code := q.Get("code")
				if u.Scheme+"://"+u.Host+u.Path != "https://finforge.test/cb" || len(q) != 3 || q.Get("keep") != "1" || q.Get("state") != "st 1" {
					t.Fatalf("redirect: %s", loc)
				}
				if !strings.HasPrefix(code, "nbac_") || len(code) < len("nbac_")+20 {
					t.Fatalf("code: %q", code)
				}
				wantLoc := "https://finforge.test/cb?" + url.Values{"code": {code}, "keep": {"1"}, "state": {"st 1"}}.Encode()
				if loc != wantLoc {
					t.Fatalf("redirect:\n got %s\nwant %s", loc, wantLoc)
				}

				// The stored code row, field by field. It is keyed by the code's hash.
				wantRole := ""
				detailOrg := ""
				if org != "" {
					wantRole = fin.orgRole
					detailOrg = " org=" + org + " org_role=" + fin.orgRole
				}
				row, err := f.mem.ConsumeCode(context.Background(), secrets.Hash(code), f.now)
				if err != nil {
					t.Fatalf("code row: %v", err)
				}
				want := store.Code{ClientID: f.client.ID, RedirectURI: "https://finforge.test/cb?keep=1", Challenge: f.chal, Scope: "read write",
					Subject: fin.subject, ServiceID: f.svc.ID, Org: org, OrgRole: wantRole, ExpiresAt: f.now.Add(5 * time.Minute)}
				if !reflect.DeepEqual(row, want) {
					t.Fatalf("code row:\n got %+v\nwant %+v", row, want)
				}

				// Exactly one audit entry.
				wantAudit := []store.AuditEvent{{At: f.now, Kind: "oauth.approve", Actor: fin.actor, ServiceID: f.svc.ID,
					Detail: "client=" + f.client.ID + " scope=" + "read write" + fin.via + detailOrg, IP: "9.9.9.9"}}
				if got := f.auditFrom(mark); !reflect.DeepEqual(got, wantAudit) {
					t.Fatalf("audit:\n got %+v\nwant %+v", got, wantAudit)
				}

				// Spent: a second attempt finds nothing and writes nothing.
				if _, err := fin.run(f, id, "9.9.9.9"); !errors.Is(err, store.ErrNotFound) {
					t.Fatalf("second finish: %v", err)
				}
				if got := f.auditFrom(mark); len(got) != 1 {
					t.Fatalf("second finish wrote audit: %+v", got)
				}
			})
		}
	}
}

// Every way of finishing (denial included) answers ErrNotFound, writes no
// audit entry and stores no code when the request is unknown or has expired;
// expiry is inclusive of the expiry instant.
func TestCompleteMissingOrExpired(t *testing.T) {
	type way struct {
		name string
		run  func(f *completeFixture, id, ip string) (string, error)
	}
	ways := []way{}
	for _, fin := range finishers() {
		ways = append(ways, way{fin.name, fin.run})
	}
	ways = append(ways, way{"deny", func(f *completeFixture, id, ip string) (string, error) {
		return f.s.Deny(context.Background(), id, ip)
	}})
	for _, w := range ways {
		t.Run(w.name+"/unknown", func(t *testing.T) {
			f := newCompleteFixture(t)
			mark := len(f.mem.Audit)
			loc, err := w.run(f, "nope", "ip")
			if !errors.Is(err, store.ErrNotFound) || loc != "" {
				t.Fatalf("unknown: %q %v", loc, err)
			}
			if got := f.auditFrom(mark); len(got) != 0 {
				t.Fatalf("audit: %+v", got)
			}
		})
		t.Run(w.name+"/expired at the instant", func(t *testing.T) {
			f := newCompleteFixture(t)
			id := f.park(t, "read", "")
			mark := len(f.mem.Audit)
			// One nanosecond before expiry the request is still there.
			f.s.Now = func() time.Time { return f.now.Add(10*time.Minute - time.Nanosecond) }
			f.pending(t, id, true)
			f.s.Now = func() time.Time { return f.now.Add(10 * time.Minute) }
			loc, err := w.run(f, id, "ip")
			if !errors.Is(err, store.ErrNotFound) || loc != "" {
				t.Fatalf("expired: %q %v", loc, err)
			}
			if got := f.auditFrom(mark); len(got) != 0 {
				t.Fatalf("audit: %+v", got)
			}
		})
		t.Run(w.name+"/live one nanosecond before expiry", func(t *testing.T) {
			f := newCompleteFixture(t)
			id := f.park(t, "read", "")
			f.s.Now = func() time.Time { return f.now.Add(10*time.Minute - time.Nanosecond) }
			if _, err := w.run(f, id, "ip"); err != nil {
				t.Fatalf("live request refused: %v", err)
			}
		})
		t.Run(w.name+"/delete fails", func(t *testing.T) {
			f := newCompleteFixture(t)
			id := f.park(t, "read", "")
			mark := len(f.mem.Audit)
			boom := errors.New("boom")
			f.fault.deleteAuthzErr = boom
			loc, err := w.run(f, id, "ip")
			if !errors.Is(err, boom) || loc != "" {
				t.Fatalf("delete failure: %q %v", loc, err)
			}
			if got := f.auditFrom(mark); len(got) != 0 {
				t.Fatalf("audit: %+v", got)
			}
			if n := f.fault.codesCreated; n != 0 {
				t.Fatalf("a code was stored: %d", n)
			}
			f.pending(t, id, true)
		})
	}
}

// A failed code write returns the store's error after the request has been
// consumed, and writes no audit entry.
func TestCompleteCodeWriteFails(t *testing.T) {
	for _, fin := range finishers() {
		t.Run(fin.name, func(t *testing.T) {
			f := newCompleteFixture(t)
			id := f.park(t, "read", "org_1")
			mark := len(f.mem.Audit)
			boom := errors.New("boom")
			f.fault.createCodeErr = boom
			loc, err := fin.run(f, id, "ip")
			if !errors.Is(err, boom) || loc != "" {
				t.Fatalf("code write failure: %q %v", loc, err)
			}
			if got := f.auditFrom(mark); len(got) != 0 {
				t.Fatalf("audit: %+v", got)
			}
			f.pending(t, id, false)
		})
	}
}

func TestDenyRedirectAndAudit(t *testing.T) {
	f := newCompleteFixture(t)
	id := f.park(t, "read", "org_1")
	mark := len(f.mem.Audit)
	loc, err := f.s.Deny(context.Background(), id, "9.9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	wantLoc := "https://finforge.test/cb?" + url.Values{"error": {"access_denied"}, "keep": {"1"}, "state": {"st 1"}}.Encode()
	if loc != wantLoc {
		t.Fatalf("redirect:\n got %s\nwant %s", loc, wantLoc)
	}
	want := []store.AuditEvent{{At: f.now, Kind: "oauth.deny", Actor: "owner", ServiceID: f.svc.ID, Detail: "client=" + f.client.ID, IP: "9.9.9.9"}}
	if got := f.auditFrom(mark); !reflect.DeepEqual(got, want) {
		t.Fatalf("audit:\n got %+v\nwant %+v", got, want)
	}
	f.pending(t, id, false)
	if n := f.fault.codesCreated; n != 0 {
		t.Fatalf("deny stored a code: %d", n)
	}
}

// The user path checks before it consumes: a refusal leaves the request
// parked so another account can finish it.
func TestCompleteForUserRefusals(t *testing.T) {
	ctx := context.Background()

	t.Run("another service's user", func(t *testing.T) {
		f := newCompleteFixture(t)
		id := f.park(t, "read", "org_1")
		mark := len(f.mem.Audit)
		loc, err := f.s.CompleteForUser(ctx, id, store.User{ID: "x", ServiceID: "svc_other"}, []string{"read"}, "ip")
		var oe *Error
		if !errors.As(err, &oe) || oe.Status != 400 || oe.Code != "invalid_request" || oe.Description != "login_challenge belongs to another service" || loc != "" {
			t.Fatalf("cross-service: %q %v", loc, err)
		}
		if got := f.auditFrom(mark); len(got) != 0 {
			t.Fatalf("audit: %+v", got)
		}
		f.pending(t, id, true)
	})

	t.Run("not a member of the org", func(t *testing.T) {
		f := newCompleteFixture(t)
		id := f.park(t, "read", "org_2")
		mark := len(f.mem.Audit)
		loc, err := f.s.CompleteForUser(ctx, id, f.user, []string{"read"}, "9.9.9.9")
		if !errors.Is(err, ErrNotMember) || loc != "" {
			t.Fatalf("non-member: %q %v", loc, err)
		}
		want := []store.AuditEvent{{At: f.now, Kind: "oauth.org.denied", Actor: "usr:u1", ServiceID: f.svc.ID,
			Detail: "client=" + f.client.ID + " org=org_2 not a member", IP: "9.9.9.9"}}
		if got := f.auditFrom(mark); !reflect.DeepEqual(got, want) {
			t.Fatalf("audit:\n got %+v\nwant %+v", got, want)
		}
		f.pending(t, id, true)
		if n := f.fault.codesCreated; n != 0 {
			t.Fatalf("a code was stored: %d", n)
		}
	})

	t.Run("scope narrows to what the user holds", func(t *testing.T) {
		f := newCompleteFixture(t)
		id := f.park(t, "read write", "")
		mark := len(f.mem.Audit)
		loc, err := f.s.CompleteForUser(ctx, id, f.user, []string{"read"}, "ip")
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(loc)
		row, err := f.mem.ConsumeCode(ctx, secrets.Hash(u.Query().Get("code")), f.now)
		if err != nil || row.Scope != "read" || row.Subject != "usr:u1" {
			t.Fatalf("code row: %+v %v", row, err)
		}
		got := f.auditFrom(mark)
		if len(got) != 1 || got[0].Detail != "client="+f.client.ID+" scope=read" {
			t.Fatalf("audit: %+v", got)
		}
	})
}
