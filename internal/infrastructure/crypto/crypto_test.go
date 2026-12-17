package crypto

import (
	"testing"
	"time"
)

func TestArgon2RoundTrip(t *testing.T) {
	var a Argon2
	h, err := a.Hash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := a.Verify(h, "correct horse"); !ok || err != nil {
		t.Fatalf("verify good: %v %v", ok, err)
	}
	if ok, _ := a.Verify(h, "wrong"); ok {
		t.Fatal("verify bad password passed")
	}
}

// RFC 6238 appendix B, SHA-1, secret "12345678901234567890", truncated to 6 digits.
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"}
	for unix, want := range cases {
		if got := totpAt(key, unix/30); got != want {
			t.Errorf("t=%d: got %s want %s", unix, got, want)
		}
	}
}

func TestVerifyTOTPRejectsReplay(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32 of the RFC secret
	now := time.Unix(1234567890, 0)
	step, ok := verifyTOTP(secret, "005924", now, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := verifyTOTP(secret, "005924", now, step); ok {
		t.Fatal("replayed code accepted")
	}
}
