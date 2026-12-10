package totp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/pquerna/otp"
	ptotp "github.com/pquerna/otp/totp"
	"github.com/sevenitynet/octanox/auth"
)

const (
	defaultReplayTTL        = 90 * time.Second
	defaultBackupCodeCount  = 10
	defaultReplayMaxEntries = 10000

	AuditTOTPEnrolled     = "totp_enrolled"
	AuditTOTPDisabled     = "totp_disabled"
	AuditTOTPAdminRemoved = "totp_admin_removed"

	RateScopeEnroll  = "totp:enroll:sub"
	RateScopeDisable = "totp:disable:sub"
)

var (
	ErrAlreadyEnrolled    = errors.New("totp: already enrolled")
	ErrNotEnrolled        = errors.New("totp: not enrolled")
	ErrReplayGuardMissing = errors.New("totp: replay guard is required")
	ErrSecretChanged      = errors.New("totp: pending secret changed during enrollment")
)

var defaultValidateOpts = ptotp.ValidateOpts{
	Period:    30,
	Skew:      1,
	Digits:    otp.DigitsSix,
	Algorithm: otp.AlgorithmSHA1,
}

type ReplayGuard interface {
	MarkUsed(ctx context.Context, key string, ttl time.Duration) (firstUse bool, err error)
}

type MemoryReplayGuard struct {
	mu         sync.Mutex
	entries    map[string]time.Time
	Now        func() time.Time
	MaxEntries int
	ops        int
}

func NewMemoryReplayGuard() *MemoryReplayGuard {
	return &MemoryReplayGuard{
		entries:    make(map[string]time.Time),
		Now:        time.Now,
		MaxEntries: defaultReplayMaxEntries,
	}
}

func (g *MemoryReplayGuard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *MemoryReplayGuard) MarkUsed(_ context.Context, key string, ttl time.Duration) (bool, error) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.entries == nil {
		g.entries = make(map[string]time.Time)
	}
	g.ops++
	maxEntries := g.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultReplayMaxEntries
	}
	if g.ops%64 == 0 || len(g.entries) >= maxEntries {
		g.sweepLocked(now, maxEntries, key)
	}
	if exp, exists := g.entries[key]; exists && now.Before(exp) {
		return false, nil
	}
	if ttl > 0 {
		g.entries[key] = now.Add(ttl)
	}
	return true, nil
}

func (g *MemoryReplayGuard) sweepLocked(now time.Time, maxEntries int, keepKey string) {
	for k, exp := range g.entries {
		if !now.Before(exp) {
			delete(g.entries, k)
		}
	}
	if _, exists := g.entries[keepKey]; exists || len(g.entries) < maxEntries {
		return
	}
	var oldestKey string
	var oldestExp time.Time
	for k, exp := range g.entries {
		if oldestKey == "" || exp.Before(oldestExp) {
			oldestKey = k
			oldestExp = exp
		}
	}
	if oldestKey != "" {
		delete(g.entries, oldestKey)
	}
}

type Store interface {
	GetSecret(ctx context.Context, subject string) (storedSecret string, verified bool, err error)
	SavePendingSecret(ctx context.Context, subject, storedSecret string) error
	ActivateSecret(ctx context.Context, subject string, hashedBackupCodes []string) error
	Disable(ctx context.Context, subject string) error
	ConsumeBackupCode(ctx context.Context, subject string, matcher func(stored string) bool) (consumed bool, err error)
}

type CompareAndActivateStore interface {
	ActivateSecretIfMatch(ctx context.Context, subject, expectedStoredSecret string, hashedBackupCodes []string) error
}

type Config struct {
	Issuer           string
	SecretBox        *auth.SecretBox
	Store            Store
	ReplayGuard      ReplayGuard
	ReplayTTL        time.Duration
	BackupCodeCount  int
	BackupCodePepper []byte
	RateLimiter      auth.RateLimiter
	RatePolicy       auth.RatePolicy
	Audit            auth.AuditSink
	Now              func() time.Time
}

type Enrollment struct {
	Secret string
	URL    string
}

type Service struct {
	cfg Config
}

var _ auth.MFAVerifier = (*Service)(nil)

func NewService(cfg Config) (*Service, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("totp: issuer is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("totp: store is required")
	}
	if len(cfg.BackupCodePepper) > 0 {
		if len(cfg.BackupCodePepper) < minBackupPepperBytes {
			return nil, fmt.Errorf("totp: backup code pepper must be at least %d bytes, got %d", minBackupPepperBytes, len(cfg.BackupCodePepper))
		}
		cfg.BackupCodePepper = bytes.Clone(cfg.BackupCodePepper)
	}
	if cfg.RateLimiter != nil && (cfg.RatePolicy.Limit <= 0 || cfg.RatePolicy.Window <= 0) {
		cfg.RatePolicy = auth.RatePolicy{
			Limit:         10,
			Window:        5 * time.Minute,
			BlockDuration: 15 * time.Minute,
			FailClosed:    true,
		}
	}
	if cfg.ReplayTTL <= 0 {
		cfg.ReplayTTL = defaultReplayTTL
	}
	if cfg.BackupCodeCount <= 0 {
		cfg.BackupCodeCount = defaultBackupCodeCount
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time {
	return s.cfg.Now().UTC()
}

func (s *Service) BeginEnroll(ctx context.Context, subject, accountName string) (*Enrollment, error) {
	if subject == "" || accountName == "" {
		return nil, errors.New("totp: subject and accountName are required")
	}
	_, verified, err := s.cfg.Store.GetSecret(ctx, subject)
	if err != nil {
		return nil, err
	}
	if verified {
		return nil, ErrAlreadyEnrolled
	}
	key, err := ptotp.Generate(ptotp.GenerateOpts{
		Issuer:      s.cfg.Issuer,
		AccountName: accountName,
	})
	if err != nil {
		return nil, err
	}
	secret := key.Secret()
	stored := secret
	if s.cfg.SecretBox != nil {
		enc, err := s.cfg.SecretBox.Encrypt(secret)
		if err != nil {
			return nil, err
		}
		stored = enc
	}
	if err := s.cfg.Store.SavePendingSecret(ctx, subject, stored); err != nil {
		return nil, err
	}
	return &Enrollment{
		Secret: secret,
		URL:    key.URL(),
	}, nil
}

func (s *Service) VerifyEnroll(ctx context.Context, subject, code string) ([]string, error) {
	if subject == "" {
		return nil, auth.ErrMFAInvalid
	}
	if err := s.reserveRateLimit(ctx, RateScopeEnroll, subject); err != nil {
		return nil, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, auth.ErrMFAInvalid
	}
	storedSecret, verified, err := s.cfg.Store.GetSecret(ctx, subject)
	if err != nil {
		return nil, err
	}
	if storedSecret == "" {
		return nil, ErrNotEnrolled
	}
	if verified {
		return nil, ErrAlreadyEnrolled
	}
	plainSecret, err := s.decryptSecret(storedSecret)
	if err != nil {
		return nil, err
	}
	if !s.validateCode(plainSecret, code) {
		return nil, auth.ErrMFAInvalid
	}
	if err := s.claimCode(ctx, subject, code); err != nil {
		return nil, err
	}
	plainCodes, err := GenerateBackupCodes(s.cfg.BackupCodeCount)
	if err != nil {
		return nil, err
	}
	hashedCodes := make([]string, len(plainCodes))
	for i, c := range plainCodes {
		var h string
		var hErr error
		if len(s.cfg.BackupCodePepper) >= minBackupPepperBytes {
			h, hErr = HashBackupCodeWithPepper(c, s.cfg.BackupCodePepper)
		} else {
			h, hErr = HashBackupCode(c)
		}
		if hErr != nil {
			return nil, hErr
		}
		hashedCodes[i] = h
	}
	if casStore, ok := s.cfg.Store.(CompareAndActivateStore); ok {
		if err := casStore.ActivateSecretIfMatch(ctx, subject, storedSecret, hashedCodes); err != nil {
			return nil, err
		}
	} else if err := s.cfg.Store.ActivateSecret(ctx, subject, hashedCodes); err != nil {
		return nil, err
	}
	if s.cfg.RateLimiter != nil {
		_ = s.cfg.RateLimiter.Reset(ctx, RateScopeEnroll, subject)
	}
	auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
		Type:      AuditTOTPEnrolled,
		Timestamp: s.now(),
		Subject:   subject,
		Method:    "totp",
	})
	return plainCodes, nil
}

func (s *Service) Verify(ctx context.Context, subject string, factor auth.MFAFactor) error {
	code := strings.TrimSpace(factor.Code)
	if subject == "" || code == "" {
		return auth.ErrMFAInvalid
	}
	storedSecret, verified, err := s.cfg.Store.GetSecret(ctx, subject)
	if err != nil {
		return err
	}
	if !verified || storedSecret == "" {
		return auth.ErrMFAInvalid
	}
	plainSecret, decryptErr := s.decryptSecret(storedSecret)
	if decryptErr == nil && s.validateCode(plainSecret, code) {
		if err := s.claimCode(ctx, subject, code); err != nil {
			return err
		}
		return nil
	}
	consumed, err := s.cfg.Store.ConsumeBackupCode(ctx, subject, func(stored string) bool {
		return VerifyBackupCodeWithPepper(stored, code, s.cfg.BackupCodePepper, s.cfg.SecretBox)
	})
	if err != nil {
		return err
	}
	if consumed {
		return nil
	}
	if decryptErr != nil {
		return decryptErr
	}
	return auth.ErrMFAInvalid
}

func (s *Service) Disable(ctx context.Context, subject, code string) error {
	if subject == "" {
		return auth.ErrMFAInvalid
	}
	if err := s.reserveRateLimit(ctx, RateScopeDisable, subject); err != nil {
		return err
	}
	if err := s.Verify(ctx, subject, auth.MFAFactor{Method: "totp", Code: code}); err != nil {
		return err
	}
	if err := s.cfg.Store.Disable(ctx, subject); err != nil {
		return err
	}
	if s.cfg.RateLimiter != nil {
		_ = s.cfg.RateLimiter.Reset(ctx, RateScopeDisable, subject)
	}
	auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
		Type:      AuditTOTPDisabled,
		Timestamp: s.now(),
		Subject:   subject,
		Method:    "totp",
	})
	return nil
}

func (s *Service) reserveRateLimit(ctx context.Context, scope, subject string) error {
	if s.cfg.RateLimiter == nil {
		return nil
	}
	dec, err := s.cfg.RateLimiter.Reserve(ctx, scope, subject, s.cfg.RatePolicy)
	if err != nil {
		if s.cfg.RatePolicy.FailClosed {
			return auth.ErrRateLimited.Wrap(err)
		}
		return nil
	}
	if !dec.Allowed {
		return auth.ErrRateLimited.WithRetryAfter(dec.RetryAfter)
	}
	return nil
}

func (s *Service) AdminRemove(ctx context.Context, actorSubject, targetSubject, clientIP string) error {
	if targetSubject == "" {
		return errors.New("totp: target subject is required")
	}
	if err := s.cfg.Store.Disable(ctx, targetSubject); err != nil {
		return err
	}
	auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
		Type:         AuditTOTPAdminRemoved,
		Timestamp:    s.now(),
		Subject:      targetSubject,
		ActorSubject: actorSubject,
		Method:       "totp",
		IP:           clientIP,
	})
	return nil
}

func (s *Service) decryptSecret(stored string) (string, error) {
	if s.cfg.SecretBox == nil {
		return stored, nil
	}
	return s.cfg.SecretBox.Decrypt(stored)
}

func (s *Service) validateCode(secret, code string) bool {
	if secret == "" || code == "" {
		return false
	}
	ok, err := ptotp.ValidateCustom(code, secret, s.now(), defaultValidateOpts)
	return err == nil && ok
}

// Fail closed when ReplayGuard is absent or errors so a cache outage can never permit TOTP replay.
func (s *Service) claimCode(ctx context.Context, subject, code string) error {
	if s.cfg.ReplayGuard == nil {
		return auth.ErrMFAInvalid.Wrap(ErrReplayGuardMissing)
	}
	sum := sha256.Sum256([]byte(code))
	key := "totp:used:" + subject + ":" + hex.EncodeToString(sum[:])
	firstUse, err := s.cfg.ReplayGuard.MarkUsed(ctx, key, s.cfg.ReplayTTL)
	if err != nil {
		return auth.ErrMFAInvalid.Wrap(err)
	}
	if !firstUse {
		return auth.ErrMFAInvalid
	}
	return nil
}
