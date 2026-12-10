package totp

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	ptotp "github.com/pquerna/otp/totp"
	"github.com/sevenitynet/octanox/auth"
)

type memoryTOTPStore struct {
	mu      sync.Mutex
	secrets map[string]totpRow
}

type totpRow struct {
	secret      string
	verified    bool
	backupCodes []string
}

func newMemoryTOTPStore() *memoryTOTPStore {
	return &memoryTOTPStore{secrets: make(map[string]totpRow)}
}

func (s *memoryTOTPStore) GetSecret(_ context.Context, subject string) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.secrets[subject]
	return r.secret, r.verified, nil
}

func (s *memoryTOTPStore) SavePendingSecret(_ context.Context, subject, storedSecret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.secrets[subject]
	r.secret = storedSecret
	r.verified = false
	s.secrets[subject] = r
	return nil
}

func (s *memoryTOTPStore) ActivateSecret(_ context.Context, subject string, hashedBackupCodes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.secrets[subject]
	r.verified = true
	r.backupCodes = append([]string(nil), hashedBackupCodes...)
	s.secrets[subject] = r
	return nil
}

func (s *memoryTOTPStore) Disable(_ context.Context, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.secrets, subject)
	return nil
}

func (s *memoryTOTPStore) ConsumeBackupCode(_ context.Context, subject string, matcher func(stored string) bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.secrets[subject]
	if !ok {
		return false, nil
	}
	for i, stored := range r.backupCodes {
		if matcher(stored) {
			r.backupCodes = append(r.backupCodes[:i], r.backupCodes[i+1:]...)
			s.secrets[subject] = r
			return true, nil
		}
	}
	return false, nil
}

type errReplayGuard struct{ err error }

func (e errReplayGuard) MarkUsed(_ context.Context, _ string, _ time.Duration) (bool, error) {
	return false, e.err
}

func mustTestSecretBox(t *testing.T) *auth.SecretBox {
	t.Helper()
	box, err := auth.NewSecretBox("enc:", []byte("0123456789abcdef0123456789abcdef"), nil)
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	return box
}

func TestService_EnrollVerifyReplayAndFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	store := newMemoryTOTPStore()
	guard := NewMemoryReplayGuard()
	guard.Now = func() time.Time { return now }
	box := mustTestSecretBox(t)

	var audits []auth.AuditEvent
	svc, err := NewService(Config{
		Issuer:          "MTN-Media",
		SecretBox:       box,
		Store:           store,
		ReplayGuard:     guard,
		BackupCodeCount: 4,
		Audit:           func(_ context.Context, e auth.AuditEvent) { audits = append(audits, e) },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	enr, err := svc.BeginEnroll(ctx, "user-1", "alice@example.com")
	if err != nil {
		t.Fatalf("BeginEnroll: %v", err)
	}
	if !strings.HasPrefix(enr.URL, "otpauth://totp/") || enr.Secret == "" {
		t.Fatalf("unexpected enrollment: %+v", enr)
	}
	storedRaw, verified, _ := store.GetSecret(ctx, "user-1")
	if !box.IsEncrypted(storedRaw) || verified {
		t.Fatalf("expected encrypted unverified pending secret, got enc=%v verified=%v", box.IsEncrypted(storedRaw), verified)
	}

	code1, err := ptotp.GenerateCode(enr.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	backupCodes, err := svc.VerifyEnroll(ctx, "user-1", code1)
	if err != nil {
		t.Fatalf("VerifyEnroll: %v", err)
	}
	if len(backupCodes) != 4 {
		t.Fatalf("expected 4 backup codes, got %d", len(backupCodes))
	}
	for _, h := range store.secrets["user-1"].backupCodes {
		if !strings.HasPrefix(h, backupCodeHashPrefix) {
			t.Fatalf("expected salted bch:v1 hash in store, got %q", h)
		}
	}

	// Re-enrolling an already verified subject must be rejected.
	if _, err := svc.BeginEnroll(ctx, "user-1", "alice@example.com"); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("expected ErrAlreadyEnrolled, got %v", err)
	}

	// Replaying the enrollment code in Verify must fail closed.
	if err := svc.Verify(ctx, "user-1", auth.MFAFactor{Method: "totp", Code: code1}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected replay rejection with ErrMFAInvalid, got %v", err)
	}

	// Next 30s window succeeds once, then rejects replay until TTL expires.
	now = now.Add(30 * time.Second)
	code2, err := ptotp.GenerateCode(enr.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode: %v", err)
	}
	if err := svc.Verify(ctx, "user-1", auth.MFAFactor{Method: "totp", Code: code2}); err != nil {
		t.Fatalf("expected valid TOTP code2 to pass, got %v", err)
	}
	if err := svc.Verify(ctx, "user-1", auth.MFAFactor{Method: "totp", Code: code2}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected code2 replay to fail with ErrMFAInvalid, got %v", err)
	}

	// Fail closed when ReplayGuard errors or is nil.
	now = now.Add(30 * time.Second)
	code3, _ := ptotp.GenerateCode(enr.Secret, now)
	svcBrokenGuard, _ := NewService(Config{
		Issuer:      "MTN-Media",
		SecretBox:   box,
		Store:       store,
		ReplayGuard: errReplayGuard{err: errors.New("redis down")},
		Now:         func() time.Time { return now },
	})
	if err := svcBrokenGuard.Verify(ctx, "user-1", auth.MFAFactor{Method: "totp", Code: code3}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected fail-closed ErrMFAInvalid on replay guard error, got %v", err)
	}
	svcNilGuard, _ := NewService(Config{
		Issuer:    "MTN-Media",
		SecretBox: box,
		Store:     store,
		Now:       func() time.Time { return now },
	})
	if err := svcNilGuard.Verify(ctx, "user-1", auth.MFAFactor{Method: "totp", Code: code3}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected fail-closed ErrMFAInvalid on nil replay guard, got %v", err)
	}

	// Disable requires valid code; AdminRemove bypasses user code and records actor/IP.
	if err := svc.Disable(ctx, "user-1", "000000"); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected Disable to reject invalid code, got %v", err)
	}
	if err := svc.Disable(ctx, "user-1", backupCodes[0]); err != nil {
		t.Fatalf("Disable with backup code: %v", err)
	}
	if err := svc.AdminRemove(ctx, "admin-1", "user-1", "203.0.113.10"); err != nil {
		t.Fatalf("AdminRemove: %v", err)
	}
	if len(audits) != 3 || audits[0].Type != AuditTOTPEnrolled || audits[1].Type != AuditTOTPDisabled || audits[2].Type != AuditTOTPAdminRemoved || audits[2].ActorSubject != "admin-1" || audits[2].IP != "203.0.113.10" {
		t.Fatalf("unexpected audit trail: %+v", audits)
	}
}

func TestBackupCodes_FormatsAndLegacy(t *testing.T) {
	box := mustTestSecretBox(t)
	h1, err := HashBackupCode("ABCD1234")
	if err != nil {
		t.Fatalf("HashBackupCode: %v", err)
	}
	h2, _ := HashBackupCode("ABCD1234")
	if h1 == h2 {
		t.Fatal("expected distinct random salts for identical backup codes")
	}
	if !VerifyBackupCode(h1, "ABCD1234", box) || VerifyBackupCode(h1, "WRONG123", box) {
		t.Fatal("salted hash verification failed")
	}

	encLegacy, err := box.Encrypt("LEG12345")
	if err != nil {
		t.Fatalf("Encrypt legacy backup code: %v", err)
	}
	if !VerifyBackupCode(encLegacy, "LEG12345", box) || VerifyBackupCode(encLegacy, "OTHER123", box) {
		t.Fatal("legacy SecretBox backup code verification failed")
	}
	if VerifyBackupCode("PLAIN123", "PLAIN123", box) {
		t.Fatal("expected plaintext backup code rejected when AllowPlaintextLegacy is false")
	}
	box.AllowPlaintextLegacy = true
	if !VerifyBackupCode("PLAIN123", "PLAIN123", box) {
		t.Fatal("expected plaintext backup code allowed when AllowPlaintextLegacy is true")
	}
}

func TestBackupCodes_PepperAndRateLimiting(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	store := newMemoryTOTPStore()
	guard := NewMemoryReplayGuard()
	guard.Now = func() time.Time { return now }
	rl := auth.NewMemoryRateLimiter()
	rl.Now = func() time.Time { return now }
	pepper := []byte("0123456789abcdef0123456789abcdef")

	// Pepper shorter than 32 bytes must be rejected.
	if _, err := NewService(Config{Issuer: "MTN", Store: store, BackupCodePepper: []byte("short")}); err == nil {
		t.Fatal("expected error for pepper shorter than 32 bytes")
	}

	svc, err := NewService(Config{
		Issuer:           "MTN",
		Store:            store,
		ReplayGuard:      guard,
		BackupCodeCount:  2,
		BackupCodePepper: pepper,
		RateLimiter:      rl,
		RatePolicy:       auth.RatePolicy{Limit: 2, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	enr, err := svc.BeginEnroll(ctx, "user-p", "bob@example.com")
	if err != nil {
		t.Fatalf("BeginEnroll: %v", err)
	}

	// VerifyEnroll rate limits after 2 failed attempts.
	for range 2 {
		if _, err := svc.VerifyEnroll(ctx, "user-p", "000000"); !errors.Is(err, auth.ErrMFAInvalid) {
			t.Fatalf("expected ErrMFAInvalid, got %v", err)
		}
	}
	if _, err := svc.VerifyEnroll(ctx, "user-p", "000000"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 3rd VerifyEnroll attempt, got %v", err)
	}

	// Advance past block duration, succeed once, and verify rate-limit counter reset.
	now = now.Add(6 * time.Minute)
	validCode, _ := ptotp.GenerateCode(enr.Secret, now)
	codes, err := svc.VerifyEnroll(ctx, "user-p", validCode)
	if err != nil {
		t.Fatalf("VerifyEnroll after block: %v", err)
	}
	for _, h := range store.secrets["user-p"].backupCodes {
		if !strings.HasPrefix(h, backupCodePepperPrefix) {
			t.Fatalf("expected bch:v2 peppered hash, got %q", h)
		}
	}

	// Pepper mismatch rejects bch:v2 while legacy bch:v1 remains compatible.
	wrongPepper := []byte("fedcba9876543210fedcba9876543210")
	if VerifyBackupCodeWithPepper(store.secrets["user-p"].backupCodes[0], codes[0], wrongPepper, nil) {
		t.Fatal("expected wrong pepper to reject bch:v2 hash")
	}
	legacyHash, _ := HashBackupCode("LEGACY99")
	if !VerifyBackupCodeWithPepper(legacyHash, "LEGACY99", pepper, nil) {
		t.Fatal("expected VerifyBackupCodeWithPepper to remain compatible with bch:v1 hashes")
	}
	if err := svc.Verify(ctx, "user-p", auth.MFAFactor{Method: "totp", Code: codes[0]}); err != nil {
		t.Fatalf("expected Verify to accept bch:v2 backup code, got %v", err)
	}

	// Disable rate limits after 2 bad attempts, then succeeds after block and resets limit.
	for range 2 {
		if err := svc.Disable(ctx, "user-p", "000000"); !errors.Is(err, auth.ErrMFAInvalid) {
			t.Fatalf("expected ErrMFAInvalid on Disable, got %v", err)
		}
	}
	if err := svc.Disable(ctx, "user-p", "000000"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 3rd Disable attempt, got %v", err)
	}
	now = now.Add(6 * time.Minute)
	if err := svc.Disable(ctx, "user-p", codes[1]); err != nil {
		t.Fatalf("Disable with peppered backup code: %v", err)
	}
}

type casTOTPStore struct {
	*memoryTOTPStore
}

func (s *casTOTPStore) ActivateSecretIfMatch(_ context.Context, subject, expectedStoredSecret string, hashedBackupCodes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.secrets[subject]
	if r.verified || r.secret != expectedStoredSecret {
		return ErrSecretChanged
	}
	r.verified = true
	r.backupCodes = append([]string(nil), hashedBackupCodes...)
	s.secrets[subject] = r
	return nil
}

type hookReplayGuard struct {
	inner  ReplayGuard
	onMark func()
}

func (g *hookReplayGuard) MarkUsed(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	ok, err := g.inner.MarkUsed(ctx, key, ttl)
	if err == nil && ok && g.onMark != nil {
		g.onMark()
	}
	return ok, err
}

func TestService_CompareAndActivateBackupFallbackAndAuditIP(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	baseStore := newMemoryTOTPStore()
	casStore := &casTOTPStore{memoryTOTPStore: baseStore}
	memGuard := NewMemoryReplayGuard()
	memGuard.Now = func() time.Time { return now }
	hookGuard := &hookReplayGuard{inner: memGuard}
	box := mustTestSecretBox(t)

	var audits []auth.AuditEvent
	svc, err := NewService(Config{
		Issuer:          "MTN-Media",
		SecretBox:       box,
		Store:           casStore,
		ReplayGuard:     hookGuard,
		BackupCodeCount: 2,
		Audit:           func(_ context.Context, e auth.AuditEvent) { audits = append(audits, e) },
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := auth.WithClientIP(context.Background(), "203.0.113.10")
	enr1, err := svc.BeginEnroll(ctx, "user-cas", "alice@example.com")
	if err != nil {
		t.Fatalf("BeginEnroll 1: %v", err)
	}
	code1, err := ptotp.GenerateCode(enr1.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode 1: %v", err)
	}

	// Simulate a concurrent BeginEnroll overwriting the pending secret before activation.
	var enr2 *Enrollment
	hookGuard.onMark = func() {
		hookGuard.onMark = nil
		var bErr error
		enr2, bErr = svc.BeginEnroll(ctx, "user-cas", "alice@example.com")
		if bErr != nil {
			t.Errorf("concurrent BeginEnroll: %v", bErr)
		}
	}
	if _, err := svc.VerifyEnroll(ctx, "user-cas", code1); !errors.Is(err, ErrSecretChanged) {
		t.Fatalf("expected ErrSecretChanged on stale pending secret, got %v", err)
	}
	if _, verified, _ := casStore.GetSecret(ctx, "user-cas"); verified {
		t.Fatal("expected subject to remain unverified after ErrSecretChanged")
	}

	// Completing enrollment for the latest pending secret succeeds and records context client IP.
	code2, err := ptotp.GenerateCode(enr2.Secret, now)
	if err != nil {
		t.Fatalf("GenerateCode 2: %v", err)
	}
	backupCodes, err := svc.VerifyEnroll(ctx, "user-cas", code2)
	if err != nil {
		t.Fatalf("VerifyEnroll 2: %v", err)
	}
	if len(audits) != 1 || audits[0].Type != AuditTOTPEnrolled || audits[0].IP != "203.0.113.10" {
		t.Fatalf("expected AuditTOTPEnrolled with context IP, got %+v", audits)
	}

	// Corrupt stored TOTP secret ciphertext so decryption fails; backup code must still recover.
	baseStore.mu.Lock()
	row := baseStore.secrets["user-cas"]
	row.secret = "enc:corrupt-ciphertext"
	baseStore.secrets["user-cas"] = row
	baseStore.mu.Unlock()

	if err := svc.Verify(ctx, "user-cas", auth.MFAFactor{Method: "totp", Code: "WRONG999"}); err == nil || errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected decrypt error when backup code does not match, got %v", err)
	}
	if err := svc.Verify(ctx, "user-cas", auth.MFAFactor{Method: "totp", Code: backupCodes[0]}); err != nil {
		t.Fatalf("expected backup code fallback to succeed despite decrypt error, got %v", err)
	}

	// Disable with remaining backup code also succeeds and populates AuditTOTPDisabled IP from context.
	if err := svc.Disable(ctx, "user-cas", backupCodes[1]); err != nil {
		t.Fatalf("Disable via backup code fallback: %v", err)
	}
	if len(audits) != 2 || audits[1].Type != AuditTOTPDisabled || audits[1].IP != "203.0.113.10" {
		t.Fatalf("expected AuditTOTPDisabled with context IP, got %+v", audits)
	}
}
