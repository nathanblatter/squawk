package store

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// expiryBoundaries pins the expiry rule of every expiring row on any Store:
// a row is live one nanosecond before its expiry and gone AT the expiry
// instant (and after it).
func expiryBoundaries(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	// A sub-second expiry, so a store that rounded to seconds would fail.
	exp := base.Add(10*time.Minute + 123456789*time.Nanosecond)
	before, at, after := exp.Add(-time.Nanosecond), exp, exp.Add(time.Nanosecond)
	notFound := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: want ErrNotFound, got %v", what, err)
		}
	}

	// Challenges (single use, so one row per probe).
	for id, c := range map[string]struct {
		now  time.Time
		live bool
	}{"x-before": {before, true}, "x-at": {at, false}, "x-after": {after, false}} {
		if err := s.PutChallenge(ctx, id, []byte("d"), exp); err != nil {
			t.Fatal(err)
		}
		data, err := s.ConsumeChallenge(ctx, id, c.now)
		if c.live && (err != nil || string(data) != "d") {
			t.Fatalf("challenge %s: %q %v", id, data, err)
		}
		if !c.live {
			notFound("challenge "+id, err)
		}
	}

	// Sessions.
	if err := s.PutSession(ctx, Session{Hash: "x-sess", CreatedAt: base, ExpiresAt: exp, IP: "1.2.3.4", Method: "passkey"}); err != nil {
		t.Fatal(err)
	}
	if gs, err := s.GetSession(ctx, "x-sess", before); err != nil || !gs.ExpiresAt.Equal(exp) {
		t.Fatalf("session before expiry: %+v %v", gs, err)
	}
	_, err := s.GetSession(ctx, "x-sess", at)
	notFound("session at expiry", err)
	_, err = s.GetSession(ctx, "x-sess", after)
	notFound("session after expiry", err)

	// Authorization requests.
	if err := s.PutAuthzRequest(ctx, AuthzRequest{ID: "x-az", ClientID: "c", RedirectURI: "https://a.test/cb", ServiceID: "svc_x", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if ga, err := s.GetAuthzRequest(ctx, "x-az", before); err != nil || !ga.ExpiresAt.Equal(exp) {
		t.Fatalf("authz before expiry: %+v %v", ga, err)
	}
	_, err = s.GetAuthzRequest(ctx, "x-az", at)
	notFound("authz at expiry", err)
	_, err = s.GetAuthzRequest(ctx, "x-az", after)
	notFound("authz after expiry", err)

	// Authorization codes (single use).
	for hash, c := range map[string]struct {
		now  time.Time
		live bool
	}{"x-code-before": {before, true}, "x-code-at": {at, false}, "x-code-after": {after, false}} {
		if err := s.CreateCode(ctx, hash, Code{ClientID: "c", Subject: "owner", ServiceID: "svc_x", ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
		gc, err := s.ConsumeCode(ctx, hash, c.now)
		if c.live && (err != nil || !gc.ExpiresAt.Equal(exp)) {
			t.Fatalf("code %s: %+v %v", hash, gc, err)
		}
		if !c.live {
			notFound("code "+hash, err)
		}
	}

	// Refresh tokens, first use.
	for hash, c := range map[string]struct {
		now  time.Time
		live bool
	}{"x-rt-before": {before, true}, "x-rt-at": {at, false}, "x-rt-after": {after, false}} {
		if err := s.CreateRefresh(ctx, RefreshToken{Hash: hash, Family: "x-fam-" + hash, ClientID: "c", ServiceID: "svc_x", Subject: "owner", IssuedAt: base, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
		rt, reused, err := s.ConsumeRefresh(ctx, hash, c.now)
		if c.live && (err != nil || reused || !rt.ExpiresAt.Equal(exp)) {
			t.Fatalf("refresh %s: %+v reused=%v %v", hash, rt, reused, err)
		}
		if !c.live {
			notFound("refresh "+hash, err)
		}
	}
	// Refresh tokens, replay of a used one: reported as reuse until the
	// expiry instant, not found from then on.
	if err := s.CreateRefresh(ctx, RefreshToken{Hash: "x-rt-used", Family: "x-fam-used", ClientID: "c", ServiceID: "svc_x", Subject: "owner", IssuedAt: base, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	if _, reused, err := s.ConsumeRefresh(ctx, "x-rt-used", base); err != nil || reused {
		t.Fatalf("refresh first use: reused=%v %v", reused, err)
	}
	if rt, reused, err := s.ConsumeRefresh(ctx, "x-rt-used", before); err != nil || !reused || rt.Family != "x-fam-used" {
		t.Fatalf("refresh replay before expiry: %+v reused=%v %v", rt, reused, err)
	}
	_, _, err = s.ConsumeRefresh(ctx, "x-rt-used", at)
	notFound("refresh replay at expiry", err)
	_, _, err = s.ConsumeRefresh(ctx, "x-rt-used", after)
	notFound("refresh replay after expiry", err)

	// Failure counters. Whole-second times: the window end is the instant
	// the count resets, for reading and for counting.
	const window = 10 * time.Minute
	until := base.Add(window)
	if n, err := s.RecordFailure(ctx, "x-rate-read", base, window); err != nil || n != 1 {
		t.Fatalf("rate start: %d %v", n, err)
	}
	if n, err := s.FailureCount(ctx, "x-rate-read", until.Add(-time.Nanosecond)); err != nil || n != 1 {
		t.Fatalf("rate read before window end: %d %v", n, err)
	}
	if n, err := s.FailureCount(ctx, "x-rate-read", until); err != nil || n != 0 {
		t.Fatalf("rate read at window end: %d %v", n, err)
	}
	if n, err := s.RecordFailure(ctx, "x-rate-live", base, window); err != nil || n != 1 {
		t.Fatalf("rate start: %d %v", n, err)
	}
	if n, err := s.RecordFailure(ctx, "x-rate-live", until.Add(-time.Nanosecond), window); err != nil || n != 2 {
		t.Fatalf("rate count before window end: %d %v", n, err)
	}
	if n, err := s.RecordFailure(ctx, "x-rate-over", base, window); err != nil || n != 1 {
		t.Fatalf("rate start: %d %v", n, err)
	}
	if n, err := s.RecordFailure(ctx, "x-rate-over", until, window); err != nil || n != 1 {
		t.Fatalf("rate count at window end must start a new window: %d %v", n, err)
	}
	// The new window runs a full window from its own start.
	if n, err := s.FailureCount(ctx, "x-rate-over", until.Add(window-time.Nanosecond)); err != nil || n != 1 {
		t.Fatalf("new window before its end: %d %v", n, err)
	}
	if n, err := s.FailureCount(ctx, "x-rate-over", until.Add(window)); err != nil || n != 0 {
		t.Fatalf("new window at its end: %d %v", n, err)
	}

	// Seen addresses: known until the instant the sighting expires.
	seenAt := base.Add(123456789 * time.Nanosecond)
	for ip, c := range map[string]struct {
		now   time.Time
		known bool
	}{"10.9.0.1": {seenAt.Add(time.Hour - time.Nanosecond), true}, "10.9.0.2": {seenAt.Add(time.Hour), false}, "10.9.0.3": {seenAt.Add(time.Hour + time.Nanosecond), false}} {
		if known, err := s.TouchSeenIP(ctx, "svc_x", "x-user", ip, seenAt, time.Hour); err != nil || known {
			t.Fatalf("seen %s first: known=%v %v", ip, known, err)
		}
		if known, err := s.TouchSeenIP(ctx, "svc_x", "x-user", ip, c.now, time.Hour); err != nil || known != c.known {
			t.Fatalf("seen %s at %s: known=%v want %v (%v)", ip, c.now.Sub(seenAt), known, c.known, err)
		}
	}
}

func TestMemoryExpiryBoundaries(t *testing.T) { expiryBoundaries(t, NewMemory()) }

// dynamoLocal gives a fresh table on DynamoDB Local, or skips the test when
// AUTH_TEST_DYNAMO_ENDPOINT is unset.
func dynamoLocal(t *testing.T) *Dynamo {
	t.Helper()
	ep := os.Getenv("AUTH_TEST_DYNAMO_ENDPOINT")
	if ep == "" {
		t.Skip("AUTH_TEST_DYNAMO_ENDPOINT unset")
	}
	ctx := context.Background()
	client := dynamodb.New(dynamodb.Options{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider("local", "local", ""),
		BaseEndpoint: aws.String(ep),
	})
	table := "auth-test-expiry-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := CreateTable(ctx, client, table); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = client.DeleteTable(ctx, &dynamodb.DeleteTableInput{TableName: &table})
	})
	return NewDynamo(client, table)
}

func TestDynamoLocalExpiryBoundaries(t *testing.T) { expiryBoundaries(t, dynamoLocal(t)) }

// TestDynamoLocalTTL pins the table-TTL attribute of every expiring row: the
// row's expiry in whole epoch seconds (rounded down) plus 60. DynamoDB reaps
// on this attribute, so it must never land before the row's real expiry.
func TestDynamoLocalTTL(t *testing.T) {
	d := dynamoLocal(t)
	ctx := context.Background()
	base := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	// 999 ms past the second: the TTL is floor(expiry) + 60, not rounded up.
	exp := base.Add(10*time.Minute + 999*time.Millisecond)
	want := exp.Unix() + 60
	if want != base.Unix()+600+60 {
		t.Fatalf("test arithmetic: %d", want)
	}

	attr := func(pk, sk, name string) int64 {
		t.Helper()
		out, err := d.db.GetItem(ctx, &dynamodb.GetItemInput{TableName: &d.table, Key: dynKey(pk, sk), ConsistentRead: aws.Bool(true)})
		if err != nil {
			t.Fatal(err)
		}
		n, ok := out.Item[name].(*types.AttributeValueMemberN)
		if !ok {
			t.Fatalf("%s/%s: no numeric %q attribute in %v", pk, sk, name, out.Item)
		}
		v, err := strconv.ParseInt(n.Value, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	check := func(what, pk, sk string, want int64) {
		t.Helper()
		if got := attr(pk, sk, "ttl"); got != want {
			t.Errorf("%s: ttl = %d, want %d", what, got, want)
		}
	}

	if err := d.PutChallenge(ctx, "t-ch", []byte("d"), exp); err != nil {
		t.Fatal(err)
	}
	check("challenge", pkChallenge+"t-ch", skMeta, want)

	if err := d.PutSession(ctx, Session{Hash: "t-sess", CreatedAt: base, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	check("session", pkSession+"t-sess", skMeta, want)

	if err := d.PutAuthzRequest(ctx, AuthzRequest{ID: "t-az", ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	check("authz request", pkAuthz+"t-az", skMeta, want)

	if err := d.CreateCode(ctx, "t-code", Code{ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	check("code", pkCode+"t-code", skMeta, want)

	if err := d.CreateRefresh(ctx, RefreshToken{Hash: "t-rt", Family: "t-fam", IssuedAt: base, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	check("refresh token", pkRefresh+"t-rt", skMeta, want)

	if err := d.PutOrgInvite(ctx, OrgInvite{ServiceID: "svc_t", OrgID: "org_t", Email: "a@x.test", Role: "member", CreatedAt: base, ExpiresAt: exp}); err != nil {
		t.Fatal(err)
	}
	check("org invite", pkOrg+"svc_t#org_t", skInvite+"a@x.test", want)

	// Seen address: expiry is now + ttl.
	seenAt := base.Add(999 * time.Millisecond)
	if _, err := d.TouchSeenIP(ctx, "svc_t", "u_t", "10.0.0.9", seenAt, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	check("seen address", pkUser+"svc_t#u_t", skSeen+"10.0.0.9", want)

	// Failure counter: the window end is stored in whole seconds (rounded
	// down), and the TTL is that plus 60.
	if _, err := d.RecordFailure(ctx, "t-rate", seenAt, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := attr(pkRate+"t-rate", skMeta, "until"); got != base.Unix()+600 {
		t.Errorf("rate: until = %d, want %d", got, base.Unix()+600)
	}
	check("failure counter", pkRate+"t-rate", skMeta, want)
	// Counting inside the window leaves both untouched.
	if n, err := d.RecordFailure(ctx, "t-rate", base.Add(5*time.Minute), time.Hour); err != nil || n != 2 {
		t.Fatalf("rate second failure: %d %v", n, err)
	}
	if got := attr(pkRate+"t-rate", skMeta, "until"); got != base.Unix()+600 {
		t.Errorf("rate after second failure: until = %d, want %d", got, base.Unix()+600)
	}
	check("failure counter after second failure", pkRate+"t-rate", skMeta, want)
}
