package secrets

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"testing"
)

func TestToken(t *testing.T) {
	a, b := Token(), Token()
	if a == b {
		t.Fatal("two tokens are equal")
	}
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw) != 32 || len(a) != 43 {
		t.Fatalf("Token() = %q: want 32 bytes as 43 unpadded base64url characters (err %v)", a, err)
	}
}

func TestBase32(t *testing.T) {
	re := regexp.MustCompile(`^[a-z2-7]+$`)
	for _, n := range []int{1, 12, 16, 40} {
		got := Base32(n)
		if len(got) != n || !re.MatchString(got) {
			t.Fatalf("Base32(%d) = %q", n, got)
		}
	}
	if a, b := Base32(16), Base32(16); a == b {
		t.Fatal("two ids are equal")
	}
}

// The stored form of existing credentials, sessions and refresh tokens must
// never change: rows written before this package existed are looked up by it.
func TestHashIsHexSHA256(t *testing.T) {
	sum := sha256.Sum256([]byte("nbk_example"))
	if got, want := Hash("nbk_example"), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("Hash = %q, want %q", got, want)
	}
	if got := Hash(""); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("Hash(\"\") = %q", got)
	}
}

func TestB64(t *testing.T) {
	if got := B64([]byte{0xfb, 0xff}); got != "-_8" {
		t.Fatalf("B64 = %q, want unpadded base64url", got)
	}
}
