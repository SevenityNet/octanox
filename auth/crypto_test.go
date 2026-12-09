package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestSecretBox_RotationAADLegacyAndParseEnvKey(t *testing.T) {
	if _, err := NewSecretBox("enc:", []byte("short-16-byte-k!"), nil); err == nil {
		t.Fatal("expected NewSecretBox to reject non-32-byte primary key")
	}

	old16 := []byte("0123456789abcdef")
	old32 := []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	new32 := []byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	// Encrypt with old 32-byte key and decrypt after rotating to new32 + previousKeys.
	oldBox, err := NewSecretBox("enc:", old32, nil)
	if err != nil {
		t.Fatalf("oldBox: %v", err)
	}
	ctOld, err := oldBox.Encrypt("totp-secret-1", []byte("kid-1"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	rotatedBox, err := NewSecretBox("enc:", new32, [][]byte{old32, old16})
	if err != nil {
		t.Fatalf("rotatedBox: %v", err)
	}
	pt, err := rotatedBox.Decrypt(ctOld, []byte("kid-1"))
	if err != nil || pt != "totp-secret-1" {
		t.Fatalf("expected rotated decrypt success, got pt=%q err=%v", pt, err)
	}
	if _, err := rotatedBox.Decrypt(ctOld, []byte("wrong-kid")); err == nil {
		t.Fatal("expected AAD mismatch to fail decryption")
	}

	// Plaintext legacy rejected by default, allowed when AllowPlaintextLegacy is true.
	if _, err := rotatedBox.Decrypt("JBSWY3DPEHPK3PXP"); err == nil {
		t.Fatal("expected plaintext value without prefix to fail when AllowPlaintextLegacy is false")
	}
	rotatedBox.AllowPlaintextLegacy = true
	if pt, err := rotatedBox.Decrypt("JBSWY3DPEHPK3PXP"); err != nil || pt != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected legacy plaintext passthrough, got pt=%q err=%v", pt, err)
	}

	// ParseEnvKey: raw 32-byte ASCII first, then standard base64 (with optional legacy sizes).
	k, err := ParseEnvKey(string(new32), false)
	if err != nil || string(k) != string(new32) {
		t.Fatalf("raw 32B parse failed: %v", err)
	}
	b64_32 := base64.StdEncoding.EncodeToString(new32)
	k, err = ParseEnvKey(b64_32, false)
	if err != nil || string(k) != string(new32) {
		t.Fatalf("base64 32B parse failed: %v", err)
	}
	b64_16 := base64.StdEncoding.EncodeToString(old16)
	if _, err := ParseEnvKey(b64_16, false); err == nil {
		t.Fatal("expected 16B base64 rejected when allowLegacySizes=false")
	}
	if k, err := ParseEnvKey(b64_16, true); err != nil || len(k) != 16 {
		t.Fatalf("expected 16B base64 allowed when allowLegacySizes=true, got len=%d err=%v", len(k), err)
	}
}

func TestRateLimiter_IPv6NormalizationAndWindowBlocking(t *testing.T) {
	if got := NormalizeRateLimitIP("2001:db8:abcd:1234::1"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("unexpected IPv6 normalization: %q", got)
	}
	if got := NormalizeRateLimitIP("[2001:db8:abcd:1234:ffff::99]:443"); got != "2001:db8:abcd:1234::/64" {
		t.Fatalf("unexpected IPv6 host:port normalization: %q", got)
	}
	if got := NormalizeRateLimitIP("::ffff:192.0.2.10"); got != "192.0.2.10" {
		t.Fatalf("unexpected IPv4-mapped normalization: %q", got)
	}

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	rl := NewMemoryRateLimiter()
	rl.Now = func() time.Time { return now }
	policy := RatePolicy{Limit: 2, Window: time.Minute, BlockDuration: 5 * time.Minute}

	ctx := context.Background()
	d1, _ := rl.Reserve(ctx, "login", "k", policy)
	d2, _ := rl.Reserve(ctx, "login", "k", policy)
	d3, _ := rl.Reserve(ctx, "login", "k", policy)
	if !d1.Allowed || d1.Remaining != 1 || !d2.Allowed || d2.Remaining != 0 || d3.Allowed || d3.RetryAfter != 5*time.Minute {
		t.Fatalf("unexpected rate decisions: d1=%+v d2=%+v d3=%+v", d1, d2, d3)
	}

	now = now.Add(5*time.Minute + time.Second)
	d4, _ := rl.Reserve(ctx, "login", "k", policy)
	if !d4.Allowed {
		t.Fatalf("expected allowance after block expired, got %+v", d4)
	}
}

func TestPassword_72ByteGuardDecoyRehashAndLifecycleTokens(t *testing.T) {
	longPw := strings.Repeat("a", 73)
	if _, err := HashPassword(longPw, bcrypt.MinCost); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong from HashPassword, got %v", err)
	}
	if _, err := VerifyPassword(longPw, DecoyPasswordHash, bcrypt.MinCost); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong from VerifyPassword, got %v", err)
	}
	if ErrPasswordTooLong.Status != 400 {
		t.Fatalf("expected HTTP 400 for ErrPasswordTooLong, got %d", ErrPasswordTooLong.Status)
	}

	cost, err := bcrypt.Cost([]byte(DecoyPasswordHash))
	if err != nil || cost != DefaultBcryptCost {
		t.Fatalf("expected valid cost-%d DecoyPasswordHash, got cost=%d err=%v", DefaultBcryptCost, cost, err)
	}
	if _, err := VerifyPassword("anything", "", DefaultBcryptCost); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on empty storedHash decoy path, got %v", err)
	}

	lowCostHash, err := HashPassword("CorrectHorse1!", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	needsRehash, err := VerifyPassword("CorrectHorse1!", lowCostHash, DefaultBcryptCost)
	if err != nil || !needsRehash {
		t.Fatalf("expected needsRehash=true err=nil, got needsRehash=%v err=%v", needsRehash, err)
	}

	policy := PasswordPolicy{MinLength: 8, RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSymbol: true}
	if err := policy.Validate("weak"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
	if err := policy.Validate("Str0ng!Pass"); err != nil {
		t.Fatalf("expected valid password, got %v", err)
	}

	ltm := NewLifecycleTokenManager()
	tok, err := ltm.Generate(LifecyclePurposePasswordReset, time.Hour)
	if err != nil || len(tok.RawToken) != 64 || len(tok.Hash) != 128 {
		t.Fatalf("unexpected lifecycle token: %+v err=%v", tok, err)
	}
	if !VerifyHashedToken(tok.RawToken, tok.Hash) {
		t.Fatal("expected VerifyHashedToken to succeed for matching token")
	}
	if VerifyHashedToken("wrong-token", tok.Hash) {
		t.Fatal("expected VerifyHashedToken to reject mismatched token")
	}
}
