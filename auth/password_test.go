package auth

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestPasswordHasher_Argon2idBcryptTransitionAndHardening(t *testing.T) {
	hasher := DefaultPasswordHasher()

	// Argon2id round-trip including >72-byte passwords.
	longPass := strings.Repeat("CorrectHorseBatteryStaple!", 4)
	hash, err := hasher.Hash(longPass)
	if err != nil {
		t.Fatalf("Hash(>72B): %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=2,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", hash)
	}
	needsRehash, err := hasher.Verify(longPass, hash)
	if err != nil || needsRehash {
		t.Fatalf("Verify valid Argon2id: needsRehash=%v err=%v", needsRehash, err)
	}
	if _, err := hasher.Verify("wrong-password", hash); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for wrong password, got %v", err)
	}
	if _, err := hasher.Verify("anything", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials on empty storedHash, got %v", err)
	}

	tooLong := strings.Repeat("x", MaxArgon2PasswordBytes+1)
	if _, err := hasher.Hash(tooLong); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong from Hash, got %v", err)
	}
	if _, err := hasher.Verify(tooLong, hash); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong from Verify, got %v", err)
	}

	// PasswordPolicy allows >72 bytes when MaxBytes is set to MaxArgon2PasswordBytes while keeping 72 default.
	if err := (PasswordPolicy{MinLength: 8, MaxBytes: MaxArgon2PasswordBytes}).Validate(longPass); err != nil {
		t.Fatalf("expected Argon2 PasswordPolicy to accept >72B password, got %v", err)
	}
	if err := (PasswordPolicy{MinLength: 8}).Validate(longPass); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected default PasswordPolicy to enforce 72B limit, got %v", err)
	}

	// Legacy bcrypt hash verifies under Argon2id hasher and flags needsRehash=true.
	bcryptHash, err := HashPassword("LegacyPass123!", bcrypt.MinCost)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	needsRehash, err = hasher.Verify("LegacyPass123!", bcryptHash)
	if err != nil || !needsRehash {
		t.Fatalf("expected bcrypt->Argon2id verify with needsRehash=true, got needsRehash=%v err=%v", needsRehash, err)
	}
	// >72-byte password against bcrypt hash must return ErrInvalidCredentials without leaking hash algorithm.
	if _, err := hasher.Verify(longPass, bcryptHash); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for >72B against bcrypt hash, got %v", err)
	}

	// Argon2id parameter upgrade triggers needsRehash=true.
	lowHasher, err := NewPasswordHasher(PasswordHasherConfig{
		Algorithm: PasswordAlgArgon2id,
		Argon2:    Argon2Params{Memory: 1024, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
	})
	if err != nil {
		t.Fatalf("NewPasswordHasher low: %v", err)
	}
	lowHash, err := lowHasher.Hash("UpgradeMe123!")
	if err != nil {
		t.Fatalf("lowHasher.Hash: %v", err)
	}
	needsRehash, err = hasher.Verify("UpgradeMe123!", lowHash)
	if err != nil || !needsRehash {
		t.Fatalf("expected Argon2id parameter upgrade needsRehash=true, got needsRehash=%v err=%v", needsRehash, err)
	}

	// Malformed, unknown, and DoS-oversized PHC hashes must be rejected.
	badHashes := []string{
		"$argon2id$v=18$m=65536,t=2,p=1$YkkUsQB6hSo1KvTiYPDvhA$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=0,t=2,p=1$YkkUsQB6hSo1KvTiYPDvhA$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=2000000,t=2,p=1$YkkUsQB6hSo1KvTiYPDvhA$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=65536,t=0,p=1$YkkUsQB6hSo1KvTiYPDvhA$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=65536,t=65,p=1$YkkUsQB6hSo1KvTiYPDvhA$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=65536,t=2,p=0$YkkUsQB6hSo1KvTiYPDvhA$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=65536,t=2,p=1$c2hvcnQ$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=65536,t=2,p=1$YkkUsQB6hSo1KvTiYPDvhA$c2hvcnQ",
		"$argon2id$v=19$m=65536,t=2,p=1$not-base64!!!$H8lUFY2XcL5gUnEkmu+BcRPy/ggfwBuc5B1Kn3uiHAI",
		"$argon2id$v=19$m=65536,t=2,p=1$YkkUsQB6hSo1KvTiYPDvhA",
		"$scrypt$n=16384,r=8,p=1$abc$def",
		"plaintext-not-a-hash",
	}
	for _, bad := range badHashes {
		if _, err := hasher.Verify("password", bad); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("expected ErrInvalidCredentials for %q, got %v", bad, err)
		}
	}
}

func TestPasswordHasher_DecoyAlgorithmAndTooLongMessage(t *testing.T) {
	if _, err := NewPasswordHasher(PasswordHasherConfig{DecoyAlgorithm: "bogus"}); err == nil {
		t.Fatal("expected error for unsupported DecoyAlgorithm")
	}
	h, err := NewPasswordHasher(PasswordHasherConfig{
		Algorithm:      PasswordAlgArgon2id,
		DecoyAlgorithm: PasswordAlgBcrypt,
		BcryptCost:     bcrypt.MinCost,
	})
	if err != nil {
		t.Fatalf("NewPasswordHasher with bcrypt decoy: %v", err)
	}
	if len(h.bcryptDecoy) == 0 {
		t.Fatal("expected bcryptDecoy precomputed when DecoyAlgorithm is bcrypt")
	}
	if _, err := h.Verify("short-pass", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for short decoy verify, got %v", err)
	}
	longPass := strings.Repeat("a", 128)
	if _, err := h.Verify(longPass, ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for >72B decoy verify, got %v", err)
	}
	if strings.Contains(ErrPasswordTooLong.Message, "72") {
		t.Fatalf("ErrPasswordTooLong.Message must not hardcode 72 bytes: %q", ErrPasswordTooLong.Message)
	}
}
