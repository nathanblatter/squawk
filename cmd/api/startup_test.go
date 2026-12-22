package main

// Startup fetches three things from AWS: the signing keys' public halves
// (KMS), the admin token hash and the Google client secret (SSM). These tests
// pin what startup does with each answer, against fakes of the two clients.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/nathanblatter/squawk/internal/config"
	"github.com/nathanblatter/squawk/internal/secrets"
)

const (
	testAdminParam  = "/test/admin-token-hash"
	testGoogleParam = "/test/google-client-secret"
)

var errBoom = errors.New("boom")

// fakeKMS answers GetPublicKey with a fresh P-256 key per key id. An id in
// fail gets that error; an id in spec gets that key spec. hook, when set,
// runs at the start of every call.
type fakeKMS struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error
	spec  map[string]kmstypes.KeySpec
	hook  func(keyID string)
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	id := aws.ToString(in.KeyId)
	f.mu.Lock()
	f.calls = append(f.calls, id)
	f.mu.Unlock()
	if f.hook != nil {
		f.hook(id)
	}
	if err := f.fail[id]; err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	spec := kmstypes.KeySpecEccNistP256
	if s, ok := f.spec[id]; ok {
		spec = s
	}
	return &kms.GetPublicKeyOutput{KeyId: aws.String("arn:aws:kms:us-east-1:000000000000:key/" + id), KeySpec: spec, PublicKey: der}, nil
}

func (f *fakeKMS) Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error) {
	return nil, errors.New("fakeKMS: Sign is not used at startup")
}

func (f *fakeKMS) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// fakeSSM answers GetParameter from values; a name in fail gets that error.
// hook, when set, runs at the start of every call.
type fakeSSM struct {
	mu        sync.Mutex
	calls     []string
	plaintext []string // names read without WithDecryption
	values    map[string]string
	fail      map[string]error
	hook      func(name string)
}

func (f *fakeSSM) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	name := aws.ToString(in.Name)
	f.mu.Lock()
	f.calls = append(f.calls, name)
	if !aws.ToBool(in.WithDecryption) {
		f.plaintext = append(f.plaintext, name)
	}
	f.mu.Unlock()
	if f.hook != nil {
		f.hook(name)
	}
	if err := f.fail[name]; err != nil {
		return nil, err
	}
	v, ok := f.values[name]
	if !ok {
		return nil, errors.New("ParameterNotFound: " + name)
	}
	return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Name: in.Name, Value: aws.String(v)}}, nil
}

func (f *fakeSSM) called() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// prodConfig is shaped like the deployed function: KMS keys, both secrets in SSM.
func prodConfig(keys ...string) config.Config {
	return config.Config{
		Issuer: "https://auth.test", Table: "t", SigningKeyIDs: keys,
		AdminTokenHashParam: testAdminParam,
		GoogleClientID:      "google-client", GoogleClientSecretParam: testGoogleParam,
	}
}

func prodParams() *fakeSSM {
	return &fakeSSM{values: map[string]string{testAdminParam: "admin-hash", testGoogleParam: "google-secret"}}
}

func testLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewJSONHandler(&buf, nil)), &buf
}

func TestLoadStartup(t *testing.T) {
	k, p := &fakeKMS{}, prodParams()
	log, logged := testLog()
	got, err := loadStartup(context.Background(), prodConfig("key-1", "key-2"), log, k, p)
	if err != nil {
		t.Fatal(err)
	}
	// The ring keeps the configured order: the first key signs.
	all := got.ring.All()
	if len(all) != 2 || all[0].KeyID() != "key-1" || all[1].KeyID() != "key-2" || got.ring.Active().KeyID() != "key-1" {
		t.Fatalf("ring: %d keys, active %q", len(all), got.ring.Active().KeyID())
	}
	if got.adminHash != "admin-hash" || got.googleSecret != "google-secret" {
		t.Fatalf("admin hash %q, google secret %q", got.adminHash, got.googleSecret)
	}
	if calls := k.called(); len(calls) != 2 {
		t.Fatalf("kms calls: %v", calls)
	}
	if calls := p.called(); len(calls) != 2 {
		t.Fatalf("ssm calls: %v", calls)
	}
	if len(p.plaintext) != 0 {
		t.Fatalf("read without decryption: %v", p.plaintext)
	}
	if logged.Len() != 0 {
		t.Fatalf("logged on a clean start: %s", logged)
	}
}

// A signing key or the admin hash that cannot be read fails startup: the
// caller gets the error and nothing else. When several things are down, the
// error is the signing key's, then the admin hash's, and the Google secret's
// failure is not logged because startup never got that far.
func TestLoadStartupFailsClosed(t *testing.T) {
	tests := []struct {
		name    string
		keys    []string
		kmsFail map[string]error
		kmsSpec map[string]kmstypes.KeySpec
		ssmFail map[string]error
		want    string
		wrapped bool // errors.Is(err, errBoom)
	}{
		{name: "kms down", kmsFail: map[string]error{"key-1": errBoom},
			want: "signer: kms GetPublicKey key-1: boom", wrapped: true},
		{name: "second key down", keys: []string{"key-1", "key-2"}, kmsFail: map[string]error{"key-2": errBoom},
			want: "signer: kms GetPublicKey key-2: boom", wrapped: true},
		{name: "key of the wrong kind", kmsSpec: map[string]kmstypes.KeySpec{"key-1": kmstypes.KeySpecRsa2048},
			want: "signer: kms key key-1 is RSA_2048, want ECC_NIST_P256"},
		{name: "same key listed twice", keys: []string{"key-1", "key-1"},
			want: `signer: duplicate kid "key-1"`},
		{name: "admin hash unreadable", ssmFail: map[string]error{testAdminParam: errBoom},
			want: "read ssm " + testAdminParam + ": boom", wrapped: true},
		{name: "kms and admin hash down", kmsFail: map[string]error{"key-1": errBoom}, ssmFail: map[string]error{testAdminParam: errors.New("ssm down")},
			want: "signer: kms GetPublicKey key-1: boom", wrapped: true},
		{name: "kms and google secret down", kmsFail: map[string]error{"key-1": errBoom}, ssmFail: map[string]error{testGoogleParam: errors.New("ssm down")},
			want: "signer: kms GetPublicKey key-1: boom", wrapped: true},
		{name: "admin hash and google secret down", ssmFail: map[string]error{testAdminParam: errBoom, testGoogleParam: errors.New("ssm down")},
			want: "read ssm " + testAdminParam + ": boom", wrapped: true},
		{name: "everything down", kmsFail: map[string]error{"key-1": errBoom}, ssmFail: map[string]error{testAdminParam: errors.New("ssm down"), testGoogleParam: errors.New("ssm down")},
			want: "signer: kms GetPublicKey key-1: boom", wrapped: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := tt.keys
			if keys == nil {
				keys = []string{"key-1"}
			}
			k := &fakeKMS{fail: tt.kmsFail, spec: tt.kmsSpec}
			p := prodParams()
			p.fail = tt.ssmFail
			log, logged := testLog()
			got, err := loadStartup(context.Background(), prodConfig(keys...), log, k, p)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if tt.wrapped && !errors.Is(err, errBoom) {
				t.Fatalf("err does not wrap the cause: %v", err)
			}
			if got.ring != nil || got.adminHash != "" || got.googleSecret != "" {
				t.Fatalf("partial result on failure: ring=%v admin=%q google=%q", got.ring != nil, got.adminHash, got.googleSecret)
			}
			if logged.Len() != 0 {
				t.Fatalf("logged on a failed start: %s", logged)
			}
		})
	}
}

// The Google secret is the one thing startup may lose: the API comes up with
// Sign in with Google off, and says so in the log.
func TestLoadStartupGoogleSecretUnavailable(t *testing.T) {
	k, p := &fakeKMS{}, prodParams()
	p.fail = map[string]error{testGoogleParam: errBoom}
	log, logged := testLog()
	got, err := loadStartup(context.Background(), prodConfig("key-1"), log, k, p)
	if err != nil {
		t.Fatal(err)
	}
	if got.ring == nil || got.adminHash != "admin-hash" || got.googleSecret != "" {
		t.Fatalf("ring=%v admin=%q google=%q", got.ring != nil, got.adminHash, got.googleSecret)
	}
	out := logged.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `"level":"ERROR"`) ||
		!strings.Contains(out, "google client secret unavailable; Sign in with Google disabled") ||
		!strings.Contains(out, "read ssm "+testGoogleParam+": boom") {
		t.Fatalf("log: %s", out)
	}
}

// Which reads happen depends on the config alone.
func TestLoadStartupReadsOnlyWhatIsConfigured(t *testing.T) {
	t.Run("dev: local key, plain admin token, plain google secret", func(t *testing.T) {
		k, p := &fakeKMS{}, &fakeSSM{}
		log, _ := testLog()
		cfg := config.Config{LocalSigner: true, AdminToken: "dev-token", GoogleClientID: "google-client", GoogleClientSecret: "dev-secret"}
		got, err := loadStartup(context.Background(), cfg, log, k, p)
		if err != nil {
			t.Fatal(err)
		}
		if len(k.called()) != 0 || len(p.called()) != 0 {
			t.Fatalf("AWS calls in dev: kms %v ssm %v", k.called(), p.called())
		}
		if len(got.ring.All()) != 1 || !strings.HasPrefix(got.ring.Active().KeyID(), "local-") {
			t.Fatalf("ring: %d keys, active %q", len(got.ring.All()), got.ring.Active().KeyID())
		}
		if got.adminHash != secrets.Hash("dev-token") || got.googleSecret != "dev-secret" {
			t.Fatalf("admin hash %q, google secret %q", got.adminHash, got.googleSecret)
		}
	})
	t.Run("no admin token configured: the bearer is off", func(t *testing.T) {
		k, p := &fakeKMS{}, prodParams()
		log, _ := testLog()
		cfg := prodConfig("key-1")
		cfg.AdminTokenHashParam = ""
		got, err := loadStartup(context.Background(), cfg, log, k, p)
		if err != nil {
			t.Fatal(err)
		}
		if got.adminHash != "" || got.googleSecret != "google-secret" {
			t.Fatalf("admin hash %q, google secret %q", got.adminHash, got.googleSecret)
		}
		if calls := p.called(); len(calls) != 1 || calls[0] != testGoogleParam {
			t.Fatalf("ssm calls: %v", calls)
		}
	})
	t.Run("no google client id: the secret is not read", func(t *testing.T) {
		k, p := &fakeKMS{}, prodParams()
		log, _ := testLog()
		cfg := prodConfig("key-1")
		cfg.GoogleClientID = ""
		got, err := loadStartup(context.Background(), cfg, log, k, p)
		if err != nil {
			t.Fatal(err)
		}
		if got.adminHash != "admin-hash" || got.googleSecret != "" {
			t.Fatalf("admin hash %q, google secret %q", got.adminHash, got.googleSecret)
		}
		if calls := p.called(); len(calls) != 1 || calls[0] != testAdminParam {
			t.Fatalf("ssm calls: %v", calls)
		}
	})
	t.Run("no keys configured", func(t *testing.T) {
		log, _ := testLog()
		_, err := loadStartup(context.Background(), prodConfig(), log, &fakeKMS{}, prodParams())
		if err == nil || err.Error() != "signer: ring needs at least one key" {
			t.Fatalf("err = %v", err)
		}
	})
}

// barrier lets a call through only once n calls are waiting at it, so calls
// made one after another never get through. It reports false on a timeout.
type barrier struct {
	mu      sync.Mutex
	waiting int
	n       int
	open    chan struct{}
}

func newBarrier(n int) *barrier { return &barrier{n: n, open: make(chan struct{})} }

func (b *barrier) wait() bool {
	b.mu.Lock()
	b.waiting++
	if b.waiting == b.n {
		close(b.open)
	}
	b.mu.Unlock()
	select {
	case <-b.open:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}

// The three startup reads are in flight at the same time: each fake call
// holds until all three have started, which calls made in sequence never do.
func TestLoadStartupReadsOverlap(t *testing.T) {
	b := newBarrier(3)
	var stuck sync.Map
	hook := func(name string) {
		if !b.wait() {
			stuck.Store(name, true)
		}
	}
	k, p := &fakeKMS{hook: hook}, prodParams()
	p.hook = hook
	log, _ := testLog()
	got, err := loadStartup(context.Background(), prodConfig("key-1"), log, k, p)
	stuck.Range(func(name, _ any) bool {
		t.Errorf("%v was still waiting for the other reads after 5s: the reads do not overlap", name)
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ring == nil || got.adminHash != "admin-hash" || got.googleSecret != "google-secret" {
		t.Fatalf("ring=%v admin=%q google=%q", got.ring != nil, got.adminHash, got.googleSecret)
	}
}

// With the reads overlapping, a failure may arrive in any order. The error
// startup reports does not follow arrival: it is the signing key's first,
// then the admin hash's, as when the reads ran one after another. And a
// failed start still waits for every read, so none is left running.
func TestLoadStartupErrorDoesNotDependOnTiming(t *testing.T) {
	const (
		kmsRead    = "key-1"
		adminRead  = testAdminParam
		googleRead = testGoogleParam
	)
	tests := []struct {
		name    string
		order   []string // the order the reads are allowed to finish in
		kmsFail error
		ssmFail map[string]error
		want    string
	}{
		{name: "admin hash fails first, kms fails last", order: []string{adminRead, googleRead, kmsRead},
			kmsFail: errBoom, ssmFail: map[string]error{adminRead: errors.New("ssm down")},
			want: "signer: kms GetPublicKey key-1: boom"},
		{name: "kms fails first, admin hash fails last", order: []string{kmsRead, googleRead, adminRead},
			kmsFail: errBoom, ssmFail: map[string]error{adminRead: errors.New("ssm down")},
			want: "signer: kms GetPublicKey key-1: boom"},
		{name: "google secret fails first, admin hash fails last", order: []string{googleRead, kmsRead, adminRead},
			ssmFail: map[string]error{adminRead: errBoom, googleRead: errors.New("ssm down")},
			want:    "read ssm " + testAdminParam + ": boom"},
		{name: "admin hash fails first, the others succeed later", order: []string{adminRead, kmsRead, googleRead},
			ssmFail: map[string]error{adminRead: errBoom},
			want:    "read ssm " + testAdminParam + ": boom"},
		{name: "kms fails first, the others succeed later", order: []string{kmsRead, adminRead, googleRead},
			kmsFail: errBoom,
			want:    "signer: kms GetPublicKey key-1: boom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Each read waits for its turn; a turn ends when the read before it
			// has been let go and has had a moment to return.
			turn := map[string]chan struct{}{}
			for _, name := range tt.order {
				turn[name] = make(chan struct{})
			}
			var finished sync.Map
			hook := func(name string) {
				select {
				case <-turn[name]:
				case <-time.After(5 * time.Second):
				}
				finished.Store(name, true)
			}
			k := &fakeKMS{hook: hook}
			if tt.kmsFail != nil {
				k.fail = map[string]error{kmsRead: tt.kmsFail}
			}
			p := prodParams()
			p.fail, p.hook = tt.ssmFail, hook
			log, logged := testLog()

			type result struct {
				got startup
				err error
			}
			done := make(chan result, 1)
			go func() {
				got, err := loadStartup(context.Background(), prodConfig("key-1"), log, k, p)
				done <- result{got, err}
			}()
			for i, name := range tt.order {
				close(turn[name])
				if i == len(tt.order)-1 {
					break
				}
				// The reads still held back keep startup from returning.
				select {
				case r := <-done:
					t.Fatalf("returned before %v finished: %v", tt.order[i+1:], r.err)
				case <-time.After(20 * time.Millisecond):
				}
			}
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("loadStartup did not return")
			}
			for _, name := range tt.order {
				if _, ok := finished.Load(name); !ok {
					t.Errorf("%s was not read", name)
				}
			}
			if r.err == nil || r.err.Error() != tt.want {
				t.Fatalf("err = %v, want %q", r.err, tt.want)
			}
			if r.got.ring != nil || r.got.adminHash != "" || r.got.googleSecret != "" {
				t.Fatalf("partial result on failure: ring=%v admin=%q google=%q", r.got.ring != nil, r.got.adminHash, r.got.googleSecret)
			}
			if logged.Len() != 0 {
				t.Fatalf("logged on a failed start: %s", logged)
			}
		})
	}
}
