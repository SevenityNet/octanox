package device

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sevenitynet/octanox/auth"
)

const (
	defaultPullTTL      = 5 * time.Minute
	defaultHandoffTTL   = 2 * time.Minute
	defaultPollInterval = 3 * time.Second
	userCodeAlphabet    = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	userCodeLength      = 8
)

type UserCodeFormat struct {
	Alphabet  string
	Length    int
	GroupSize int
	Separator string
}

type Config struct {
	StateStore     auth.OAuthStateStore
	RateLimiter    auth.RateLimiter
	RatePolicy     auth.RatePolicy
	PollRatePolicy auth.RatePolicy
	Pipeline       *auth.Pipeline
	Audit          auth.AuditSink
	PullTTL        time.Duration
	HandoffTTL     time.Duration
	PollInterval   time.Duration
	UserCodeFormat UserCodeFormat
	Now            func() time.Time
}

type PullStart struct {
	DeviceCode string
	UserCode   string
	ExpiresAt  time.Time
	Interval   time.Duration
}

type PollStatus string

const (
	PollPending  PollStatus = "pending"
	PollApproved PollStatus = "approved"
)

type PollResult struct {
	Status   PollStatus
	Interval time.Duration
	Outcome  *auth.PipelineOutcome
}

type HandoffCode struct {
	Code      string
	ExpiresAt time.Time
}

type pullUserRecord struct {
	DeviceCode        string         `json:"device_code"`
	TargetSessionType string         `json:"target_session_type,omitempty"`
	ClientBinding     string         `json:"client_binding,omitempty"`
	Meta              map[string]any `json:"meta,omitempty"`
	ExpiresAt         time.Time      `json:"expires_at"`
}

type pullPendingRecord struct {
	TargetSessionType string    `json:"target_session_type,omitempty"`
	ClientBinding     string    `json:"client_binding,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
}

type pullApprovedRecord struct {
	Subject           string         `json:"subject"`
	ApproverAuthTime  time.Time      `json:"approver_auth_time"`
	AMR               []string       `json:"amr,omitempty"`
	Roles             []string       `json:"roles,omitempty"`
	TargetSessionType string         `json:"target_session_type,omitempty"`
	ClientBinding     string         `json:"client_binding,omitempty"`
	Meta              map[string]any `json:"meta,omitempty"`
	ExpiresAt         time.Time      `json:"expires_at"`
}

type handoffRecord struct {
	Subject           string         `json:"subject"`
	ApproverAuthTime  time.Time      `json:"approver_auth_time"`
	AMR               []string       `json:"amr,omitempty"`
	Roles             []string       `json:"roles,omitempty"`
	TargetSessionType string         `json:"target_session_type,omitempty"`
	Meta              map[string]any `json:"meta,omitempty"`
	ExpiresAt         time.Time      `json:"expires_at"`
}

type Service struct {
	cfg       Config
	pendingMu sync.Mutex
}

func NewService(cfg Config) (*Service, error) {
	if cfg.StateStore == nil {
		return nil, errors.New("device: state store is required")
	}
	if cfg.RateLimiter == nil {
		return nil, errors.New("device: rate limiter is required")
	}
	if cfg.Pipeline == nil {
		return nil, errors.New("device: pipeline is required")
	}
	if cfg.PullTTL <= 0 {
		cfg.PullTTL = defaultPullTTL
	}
	if cfg.HandoffTTL <= 0 {
		cfg.HandoffTTL = defaultHandoffTTL
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RatePolicy.Limit <= 0 || cfg.RatePolicy.Window <= 0 {
		cfg.RatePolicy = auth.RatePolicy{
			Limit:         20,
			Window:        5 * time.Minute,
			BlockDuration: 15 * time.Minute,
			FailClosed:    true,
		}
	}
	if cfg.PollRatePolicy.Limit <= 0 || cfg.PollRatePolicy.Window <= 0 {
		pollBudget := int(cfg.PullTTL/cfg.PollInterval) * 2
		if pollBudget < 40 {
			pollBudget = 40
		}
		cfg.PollRatePolicy = auth.RatePolicy{
			Limit:      pollBudget,
			Window:     cfg.PullTTL,
			FailClosed: true,
		}
	}
	ucFmt, err := resolveUserCodeFormat(cfg.UserCodeFormat)
	if err != nil {
		return nil, err
	}
	cfg.UserCodeFormat = ucFmt
	return &Service{cfg: cfg}, nil
}

func (s *Service) now() time.Time {
	return s.cfg.Now().UTC()
}

func (s *Service) StartPull(ctx context.Context, targetSessionType, clientBinding string) (*PullStart, error) {
	return s.StartPullWithMeta(ctx, targetSessionType, clientBinding, nil)
}

func (s *Service) StartPullWithMeta(ctx context.Context, targetSessionType, clientBinding string, meta map[string]any) (*PullStart, error) {
	deviceCode, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("device: failed to generate device code: %w", err)
	}
	userCode, err := s.cfg.UserCodeFormat.generate()
	if err != nil {
		return nil, fmt.Errorf("device: failed to generate user code: %w", err)
	}
	now := s.now()
	expiresAt := now.Add(s.cfg.PullTTL)

	userRaw, err := json.Marshal(pullUserRecord{
		DeviceCode:        deviceCode,
		TargetSessionType: targetSessionType,
		ClientBinding:     clientBinding,
		Meta:              maps.Clone(meta),
		ExpiresAt:         expiresAt,
	})
	if err != nil {
		return nil, err
	}
	pendingRaw, err := json.Marshal(pullPendingRecord{
		TargetSessionType: targetSessionType,
		ClientBinding:     clientBinding,
		ExpiresAt:         expiresAt,
	})
	if err != nil {
		return nil, err
	}

	userKey := pullUserKey(s.cfg.UserCodeFormat.normalize(userCode))
	if err := s.cfg.StateStore.Set(ctx, userKey, string(userRaw), s.cfg.PullTTL); err != nil {
		return nil, err
	}
	if err := s.cfg.StateStore.Set(ctx, pullPendingKey(deviceCode), string(pendingRaw), s.cfg.PullTTL); err != nil {
		_, _ = s.cfg.StateStore.Pop(ctx, userKey)
		return nil, err
	}
	return &PullStart{
		DeviceCode: deviceCode,
		UserCode:   userCode,
		ExpiresAt:  expiresAt,
		Interval:   s.cfg.PollInterval,
	}, nil
}

func (s *Service) ApprovePull(ctx context.Context, userCode string, approver *auth.Principal, maxFreshAge time.Duration, clientIP string) error {
	now := s.now()
	if err := checkFreshApprover(approver, maxFreshAge, now); err != nil {
		return err
	}
	if err := s.reserveRateLimits(ctx, "device:approve:sub", approver.Subject, "device:approve:ip", auth.NormalizeRateLimitIP(clientIP)); err != nil {
		return err
	}
	normCode := s.cfg.UserCodeFormat.normalize(userCode)
	if normCode == "" {
		return auth.ErrStateInvalid
	}
	raw, err := s.cfg.StateStore.Pop(ctx, pullUserKey(normCode))
	if err != nil {
		return err
	}
	if raw == "" {
		return auth.ErrStateInvalid
	}
	var rec pullUserRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return auth.ErrStateInvalid
	}
	rem := rec.ExpiresAt.Sub(now)
	if rem <= 0 || rec.DeviceCode == "" {
		return auth.ErrStateInvalid
	}
	approved := pullApprovedRecord{
		Subject:           approver.Subject,
		ApproverAuthTime:  approver.AuthTime.UTC(),
		AMR:               slices.Clone(approver.AMR),
		Roles:             slices.Clone(approver.Roles),
		TargetSessionType: rec.TargetSessionType,
		ClientBinding:     rec.ClientBinding,
		Meta:              maps.Clone(rec.Meta),
		ExpiresAt:         rec.ExpiresAt,
	}
	approvedRaw, err := json.Marshal(approved)
	if err != nil {
		return err
	}
	if err := s.cfg.StateStore.Set(ctx, pullApprovedKey(rec.DeviceCode), string(approvedRaw), rem); err != nil {
		return err
	}
	s.pendingMu.Lock()
	_, _ = s.cfg.StateStore.Pop(ctx, pullPendingKey(rec.DeviceCode))
	s.pendingMu.Unlock()

	auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
		Type:         auth.AuditDeviceApproved,
		Timestamp:    now,
		Subject:      approver.Subject,
		ActorSubject: approver.Subject,
		SessionID:    approver.SessionID,
		SessionType:  rec.TargetSessionType,
		Method:       "device_pull",
		IP:           clientIP,
	})
	return nil
}

func (s *Service) PollPull(ctx context.Context, deviceCode, clientBinding, clientIP string) (*PollResult, error) {
	codeKey := ""
	if deviceCode != "" {
		codeKey = hashKey(deviceCode)
	}
	if err := s.reserveRateLimitsWithPolicy(ctx, s.cfg.PollRatePolicy, "device:poll:code", codeKey, "device:poll:ip", auth.NormalizeRateLimitIP(clientIP)); err != nil {
		return nil, err
	}
	if deviceCode == "" {
		return nil, auth.ErrStateInvalid
	}
	now := s.now()
	if res, handled, err := s.tryRedeemApproved(ctx, deviceCode, clientBinding, clientIP, now); handled {
		return res, err
	}
	pending, err := s.peekPending(ctx, deviceCode, now)
	if err != nil {
		return nil, err
	}
	if pending != nil {
		if subtle.ConstantTimeCompare([]byte(clientBinding), []byte(pending.ClientBinding)) != 1 {
			return nil, auth.ErrUnauthorized
		}
		return &PollResult{Status: PollPending, Interval: s.cfg.PollInterval}, nil
	}
	// Re-check approved once in case ApprovePull transitioned the state between tryRedeemApproved and peekPending.
	if res, handled, err := s.tryRedeemApproved(ctx, deviceCode, clientBinding, clientIP, now); handled {
		return res, err
	}
	return nil, auth.ErrStateInvalid
}

func (s *Service) tryRedeemApproved(ctx context.Context, deviceCode, clientBinding, clientIP string, now time.Time) (*PollResult, bool, error) {
	key := pullApprovedKey(deviceCode)
	raw, err := s.cfg.StateStore.Pop(ctx, key)
	if err != nil {
		return nil, true, err
	}
	if raw == "" {
		return nil, false, nil
	}
	var rec pullApprovedRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil || now.After(rec.ExpiresAt) {
		return nil, true, auth.ErrStateInvalid
	}
	// Re-store untouched on binding mismatch so a stray caller cannot burn the legitimate client's approved code.
	if subtle.ConstantTimeCompare([]byte(clientBinding), []byte(rec.ClientBinding)) != 1 {
		if rem := rec.ExpiresAt.Sub(now); rem > 0 {
			_ = s.cfg.StateStore.Set(ctx, key, raw, rem)
		}
		return nil, true, auth.ErrUnauthorized
	}
	s.pendingMu.Lock()
	_, _ = s.cfg.StateStore.Pop(ctx, pullPendingKey(deviceCode))
	s.pendingMu.Unlock()

	var extra any
	if len(rec.Meta) > 0 {
		extra = maps.Clone(rec.Meta)
	}
	outcome, err := s.cfg.Pipeline.Complete(ctx, auth.PrimaryResult{
		Subject:     rec.Subject,
		Method:      "device",
		SessionType: rec.TargetSessionType,
		AMR:         slices.Clone(rec.AMR),
		Roles:       slices.Clone(rec.Roles),
		ClientIP:    clientIP,
		MaxAuthTime: rec.ApproverAuthTime,
		Extra:       extra,
	})
	if err != nil {
		return &PollResult{Status: PollApproved, Outcome: outcome}, true, err
	}
	return &PollResult{Status: PollApproved, Outcome: outcome}, true, nil
}

func (s *Service) peekPending(ctx context.Context, deviceCode string, now time.Time) (*pullPendingRecord, error) {
	key := pullPendingKey(deviceCode)
	if rs, ok := s.cfg.StateStore.(auth.ReadableStateStore); ok {
		raw, err := rs.Get(ctx, key)
		if err != nil || raw == "" {
			return nil, err
		}
		var rec pullPendingRecord
		if err := json.Unmarshal([]byte(raw), &rec); err != nil {
			return nil, nil
		}
		if !rec.ExpiresAt.After(now) {
			return nil, nil
		}
		return &rec, nil
	}

	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()

	raw, err := s.cfg.StateStore.Pop(ctx, key)
	if err != nil || raw == "" {
		return nil, err
	}
	var rec pullPendingRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, nil
	}
	rem := rec.ExpiresAt.Sub(now)
	if rem <= 0 {
		return nil, nil
	}
	if err := s.cfg.StateStore.Set(ctx, key, raw, rem); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Service) CreateHandoff(ctx context.Context, approver *auth.Principal, maxFreshAge time.Duration, targetSessionType, clientIP string) (*HandoffCode, error) {
	return s.CreateHandoffWithMeta(ctx, approver, maxFreshAge, targetSessionType, clientIP, nil)
}

func (s *Service) CreateHandoffWithMeta(ctx context.Context, approver *auth.Principal, maxFreshAge time.Duration, targetSessionType, clientIP string, meta map[string]any) (*HandoffCode, error) {
	now := s.now()
	if err := checkFreshApprover(approver, maxFreshAge, now); err != nil {
		return nil, err
	}
	if err := s.reserveRateLimits(ctx, "device:handoff:create:sub", approver.Subject, "device:handoff:create:ip", auth.NormalizeRateLimitIP(clientIP)); err != nil {
		return nil, err
	}
	code, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("device: failed to generate handoff code: %w", err)
	}
	expiresAt := now.Add(s.cfg.HandoffTTL)
	raw, err := json.Marshal(handoffRecord{
		Subject:           approver.Subject,
		ApproverAuthTime:  approver.AuthTime.UTC(),
		AMR:               slices.Clone(approver.AMR),
		Roles:             slices.Clone(approver.Roles),
		TargetSessionType: targetSessionType,
		Meta:              maps.Clone(meta),
		ExpiresAt:         expiresAt,
	})
	if err != nil {
		return nil, err
	}
	if err := s.cfg.StateStore.Set(ctx, handoffKey(code), string(raw), s.cfg.HandoffTTL); err != nil {
		return nil, err
	}
	auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
		Type:         auth.AuditDeviceApproved,
		Timestamp:    now,
		Subject:      approver.Subject,
		ActorSubject: approver.Subject,
		SessionID:    approver.SessionID,
		SessionType:  targetSessionType,
		Method:       "device_handoff",
		IP:           clientIP,
	})
	return &HandoffCode{Code: code, ExpiresAt: expiresAt}, nil
}

func (s *Service) RedeemHandoff(ctx context.Context, code, clientIP, userAgent string) (*auth.PipelineOutcome, error) {
	codeKey := ""
	if code != "" {
		codeKey = hashKey(code)
	}
	if err := s.reserveRateLimits(ctx, "device:handoff:code", codeKey, "device:handoff:ip", auth.NormalizeRateLimitIP(clientIP)); err != nil {
		return nil, err
	}
	if code == "" {
		return nil, auth.ErrStateInvalid
	}
	raw, err := s.cfg.StateStore.Pop(ctx, handoffKey(code))
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, auth.ErrStateInvalid
	}
	var rec handoffRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, auth.ErrStateInvalid
	}
	if s.now().After(rec.ExpiresAt) {
		return nil, auth.ErrStateInvalid
	}
	var extra any
	if len(rec.Meta) > 0 {
		extra = maps.Clone(rec.Meta)
	}
	return s.cfg.Pipeline.Complete(ctx, auth.PrimaryResult{
		Subject:     rec.Subject,
		Method:      "device",
		SessionType: rec.TargetSessionType,
		AMR:         slices.Clone(rec.AMR),
		Roles:       slices.Clone(rec.Roles),
		ClientIP:    clientIP,
		UserAgent:   userAgent,
		MaxAuthTime: rec.ApproverAuthTime,
		Extra:       extra,
	})
}

func checkFreshApprover(approver *auth.Principal, maxFreshAge time.Duration, now time.Time) error {
	if approver == nil || approver.Subject == "" {
		return auth.ErrUnauthorized
	}
	if maxFreshAge <= 0 || approver.AuthTime.IsZero() || now.Sub(approver.AuthTime) > maxFreshAge {
		return auth.ErrSessionNotFresh
	}
	return nil
}

func (s *Service) reserveRateLimits(ctx context.Context, scopeA, keyA, scopeB, keyB string) error {
	return s.reserveRateLimitsWithPolicy(ctx, s.cfg.RatePolicy, scopeA, keyA, scopeB, keyB)
}

func (s *Service) reserveRateLimitsWithPolicy(ctx context.Context, policy auth.RatePolicy, scopeA, keyA, scopeB, keyB string) error {
	if keyA != "" {
		if err := s.reserveOne(ctx, policy, scopeA, keyA); err != nil {
			return err
		}
	}
	if keyB != "" {
		if err := s.reserveOne(ctx, policy, scopeB, keyB); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) reserveOne(ctx context.Context, policy auth.RatePolicy, scope, key string) error {
	dec, err := s.cfg.RateLimiter.Reserve(ctx, scope, key, policy)
	if err != nil {
		if policy.FailClosed {
			return auth.ErrRateLimited.Wrap(err)
		}
		return nil
	}
	if !dec.Allowed {
		return auth.ErrRateLimited.WithRetryAfter(dec.RetryAfter)
	}
	return nil
}

func resolveUserCodeFormat(f UserCodeFormat) (UserCodeFormat, error) {
	if f == (UserCodeFormat{}) {
		return UserCodeFormat{
			Alphabet:  userCodeAlphabet,
			Length:    userCodeLength,
			GroupSize: 4,
			Separator: "-",
		}, nil
	}
	if f.Alphabet == "" {
		f.Alphabet = userCodeAlphabet
	} else if len(f.Alphabet) < 2 {
		return UserCodeFormat{}, errors.New("device: user code alphabet must have at least 2 characters")
	} else {
		for i := 0; i < len(f.Alphabet); i++ {
			if f.Alphabet[i] >= 0x80 {
				return UserCodeFormat{}, errors.New("device: user code alphabet must be ASCII")
			}
		}
	}
	if f.Length == 0 {
		f.Length = userCodeLength
	} else if f.Length < 4 {
		return UserCodeFormat{}, errors.New("device: user code length must be at least 4")
	}
	if f.GroupSize < 0 {
		return UserCodeFormat{}, errors.New("device: user code group size must be non-negative")
	}
	if f.GroupSize > 0 && f.Separator == "" {
		f.Separator = "-"
	}
	return f, nil
}

func (f UserCodeFormat) generate() (string, error) {
	alphaLen := big.NewInt(int64(len(f.Alphabet)))
	var b strings.Builder
	for i := range f.Length {
		if i > 0 && f.GroupSize > 0 && i%f.GroupSize == 0 && f.Separator != "" {
			b.WriteString(f.Separator)
		}
		idx, err := rand.Int(rand.Reader, alphaLen)
		if err != nil {
			return "", err
		}
		b.WriteByte(f.Alphabet[idx.Int64()])
	}
	return b.String(), nil
}

func (f UserCodeFormat) normalize(code string) string {
	if f.Separator != "" {
		code = strings.ReplaceAll(code, f.Separator, "")
	}
	hasUpper, hasLower := false, false
	for i := 0; i < len(f.Alphabet); i++ {
		c := f.Alphabet[i]
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		} else if c >= 'a' && c <= 'z' {
			hasLower = true
		}
	}
	var b strings.Builder
	b.Grow(len(code))
	for i := 0; i < len(code); i++ {
		c := code[i]
		if c == ' ' || c == '\t' {
			continue
		}
		if hasUpper && !hasLower && c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		} else if hasLower && !hasUpper && c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func pullUserKey(normUserCode string) string {
	return "device:user:" + normUserCode
}

func pullPendingKey(deviceCode string) string {
	return "device:pending:" + deviceCode
}

func pullApprovedKey(deviceCode string) string {
	return "device:approved:" + deviceCode
}

func handoffKey(code string) string {
	return "device:handoff:" + code
}

func hashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
