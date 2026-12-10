package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"time"
)

type AccountPolicy interface {
	Evaluate(ctx context.Context, subject, method, clientIP string) error
}

type AccountPolicyFunc func(ctx context.Context, subject, method, clientIP string) error

func (f AccountPolicyFunc) Evaluate(ctx context.Context, subject, method, clientIP string) error {
	return f(ctx, subject, method, clientIP)
}

type MFAFactor struct {
	Method string
	Code   string
	Proof  string
	Data   any
}

type MFAVerifier interface {
	Verify(ctx context.Context, subject string, factor MFAFactor) error
}

type MFAPolicy struct {
	SkipMethods   map[string]bool
	SkipProviders map[string]bool
}

// DefaultMFAPolicy skips local TOTP only for OIDC RP (enforced upstream); UV passkeys set MFAAlreadySatisfied directly.
func DefaultMFAPolicy() MFAPolicy {
	return MFAPolicy{
		SkipMethods:   map[string]bool{"oidcrp": true},
		SkipProviders: map[string]bool{},
	}
}

func (p MFAPolicy) RequiresMFA(res PrimaryResult) bool {
	if !res.MFAEnrolled || res.MFAAlreadySatisfied {
		return false
	}
	if p.SkipMethods[res.Method] {
		return false
	}
	if res.Method == "social" && res.Provider != "" && p.SkipProviders[res.Provider] {
		return false
	}
	return true
}

type PrimaryResult struct {
	Subject             string
	Method              string
	Provider            string
	SessionType         string
	AMR                 []string
	Roles               []string
	ClientIP            string
	UserAgent           string
	AccessTTL           time.Duration
	RefreshTTL          time.Duration
	MaxAuthTime         time.Time
	MFAEnrolled         bool
	MFAMethods          []string
	MFAAlreadySatisfied bool
	InlineMFA           *MFAFactor
	Claims              map[string]any
	Extra               any
}

type PipelineStatus string

const (
	StatusIssued      PipelineStatus = "issued"
	StatusMFARequired PipelineStatus = "mfa_required"
	StatusDenied      PipelineStatus = "denied"

	MFARateScopeSub       = "mfa:sub"
	MFARateScopeIP        = "mfa:ip"
	MFARateScopeChallenge = "mfa:challenge"
)

type PendingMFAChallenge struct {
	ChallengeID  string
	BindingToken string
	Methods      []string
	ExpiresAt    time.Time
}

type PipelineOutcome struct {
	Status    PipelineStatus
	Tokens    *TokenPair
	Challenge *PendingMFAChallenge
	Error     error
}

type VerifyPendingMFARequest struct {
	ChallengeID  string
	BindingToken string
	Factor       MFAFactor
	ClientIP     string
	UserAgent    string
}

type PipelineConfig struct {
	AccountPolicy      AccountPolicy
	MFAPolicy          *MFAPolicy
	MFAVerifiers       map[string]MFAVerifier
	StateStore         OAuthStateStore
	RateLimiter        RateLimiter
	MFARatePolicy      RatePolicy
	MFAIPRatePolicy    RatePolicy
	SessionManager     *SessionManager
	AuditSink          AuditSink
	PendingTTL         time.Duration
	MaxPendingAttempts int
	Now                func() time.Time
}

type Pipeline struct {
	cfg       PipelineConfig
	mfaPolicy MFAPolicy
}

func NewPipeline(cfg PipelineConfig) (*Pipeline, error) {
	if cfg.SessionManager == nil {
		return nil, errors.New("auth: pipeline requires a SessionManager")
	}
	if len(cfg.MFAVerifiers) > 0 && cfg.RateLimiter == nil {
		return nil, errors.New("auth: pipeline requires a RateLimiter when MFAVerifiers are configured")
	}
	if cfg.PendingTTL <= 0 {
		cfg.PendingTTL = 5 * time.Minute
	}
	if cfg.MaxPendingAttempts <= 0 {
		cfg.MaxPendingAttempts = 5
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MFARatePolicy.Limit <= 0 || cfg.MFARatePolicy.Window <= 0 {
		cfg.MFARatePolicy = RatePolicy{
			Limit:         10,
			Window:        5 * time.Minute,
			BlockDuration: 15 * time.Minute,
			FailClosed:    true,
		}
	}
	if cfg.MFAIPRatePolicy.Limit <= 0 || cfg.MFAIPRatePolicy.Window <= 0 {
		cfg.MFAIPRatePolicy = RatePolicy{
			Limit:         max(cfg.MFARatePolicy.Limit*5, 50),
			Window:        cfg.MFARatePolicy.Window,
			BlockDuration: cfg.MFARatePolicy.BlockDuration,
			FailClosed:    cfg.MFARatePolicy.FailClosed,
		}
	}
	policy := DefaultMFAPolicy()
	if cfg.MFAPolicy != nil {
		policy = *cfg.MFAPolicy
	}
	return &Pipeline{cfg: cfg, mfaPolicy: policy}, nil
}

type pendingMFAState struct {
	Subject      string         `json:"subject"`
	Method       string         `json:"method"`
	SessionType  string         `json:"session_type,omitempty"`
	AMR          []string       `json:"amr,omitempty"`
	Roles        []string       `json:"roles,omitempty"`
	ClientIP     string         `json:"client_ip,omitempty"`
	UserAgent    string         `json:"user_agent,omitempty"`
	AccessTTL    time.Duration  `json:"access_ttl,omitempty"`
	RefreshTTL   time.Duration  `json:"refresh_ttl,omitempty"`
	MaxAuthTime  time.Time      `json:"max_auth_time,omitempty"`
	Claims       map[string]any `json:"claims,omitempty"`
	BindingToken string         `json:"binding_token"`
	Attempts     int            `json:"attempts"`
	MaxAttempts  int            `json:"max_attempts"`
	ExpiresAt    time.Time      `json:"expires_at"`
}

func (p *Pipeline) now() time.Time {
	return p.cfg.Now().UTC()
}

func (p *Pipeline) Complete(ctx context.Context, res PrimaryResult) (*PipelineOutcome, error) {
	if res.Subject == "" {
		return nil, errors.New("auth: primary result subject is required")
	}
	now := p.now()
	if p.cfg.AccountPolicy != nil {
		if err := p.cfg.AccountPolicy.Evaluate(ctx, res.Subject, res.Method, res.ClientIP); err != nil {
			EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
				Type:      AuditLoginFailed,
				Timestamp: now,
				Subject:   res.Subject,
				Method:    res.Method,
				IP:        res.ClientIP,
				Reason:    err.Error(),
			})
			return &PipelineOutcome{Status: StatusDenied, Error: err}, err
		}
	}

	amr := slices.Clone(res.AMR)
	if p.mfaPolicy.RequiresMFA(res) {
		if res.InlineMFA != nil {
			if err := p.reserveMFARateLimit(ctx, res.Subject, res.ClientIP); err != nil {
				EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
					Type:      AuditMFAFailed,
					Timestamp: now,
					Subject:   res.Subject,
					Method:    res.InlineMFA.Method,
					IP:        res.ClientIP,
					Reason:    "rate_limited",
				})
				return nil, err
			}
			if err := p.verifyFactor(ctx, res.Subject, *res.InlineMFA); err != nil {
				EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
					Type:      AuditMFAFailed,
					Timestamp: now,
					Subject:   res.Subject,
					Method:    res.InlineMFA.Method,
					IP:        res.ClientIP,
					Reason:    err.Error(),
				})
				return nil, err
			}
			if p.cfg.RateLimiter != nil {
				_ = p.cfg.RateLimiter.Reset(ctx, MFARateScopeSub, res.Subject)
			}
			EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
				Type:      AuditMFASuccess,
				Timestamp: now,
				Subject:   res.Subject,
				Method:    res.InlineMFA.Method,
				IP:        res.ClientIP,
			})
			amr = appendUnique(amr, res.InlineMFA.Method)
		} else {
			if p.cfg.StateStore == nil {
				return nil, errors.New("auth: state store is required for pending MFA challenges")
			}
			challengeID, err := randomHex(16)
			if err != nil {
				return nil, err
			}
			bindingToken, err := randomHex(32)
			if err != nil {
				return nil, err
			}
			expiresAt := now.Add(p.cfg.PendingTTL)
			state := pendingMFAState{
				Subject:      res.Subject,
				Method:       res.Method,
				SessionType:  res.SessionType,
				AMR:          amr,
				Roles:        slices.Clone(res.Roles),
				ClientIP:     res.ClientIP,
				UserAgent:    res.UserAgent,
				AccessTTL:    res.AccessTTL,
				RefreshTTL:   res.RefreshTTL,
				MaxAuthTime:  res.MaxAuthTime,
				Claims:       maps.Clone(res.Claims),
				BindingToken: bindingToken,
				Attempts:     0,
				MaxAttempts:  p.cfg.MaxPendingAttempts,
				ExpiresAt:    expiresAt,
			}
			raw, err := json.Marshal(state)
			if err != nil {
				return nil, err
			}
			if err := p.cfg.StateStore.Set(ctx, "mfa:"+challengeID, string(raw), p.cfg.PendingTTL); err != nil {
				return nil, err
			}
			return &PipelineOutcome{
				Status: StatusMFARequired,
				Challenge: &PendingMFAChallenge{
					ChallengeID:  challengeID,
					BindingToken: bindingToken,
					Methods:      slices.Clone(res.MFAMethods),
					ExpiresAt:    expiresAt,
				},
			}, nil
		}
	}

	return p.issueOutcome(ctx, now, res.Subject, res.Method, res.SessionType, amr, res.Roles, res.ClientIP, res.UserAgent, res.AccessTTL, res.RefreshTTL, res.MaxAuthTime, res.Claims, res.Extra)
}

func (p *Pipeline) VerifyPendingMFA(ctx context.Context, req VerifyPendingMFARequest) (*PipelineOutcome, error) {
	if p.cfg.StateStore == nil {
		return nil, errors.New("auth: state store is required for pending MFA verification")
	}
	if req.ChallengeID == "" || req.BindingToken == "" {
		return nil, ErrStateInvalid
	}
	now := p.now()
	key := "mfa:" + req.ChallengeID
	rs, readable := p.cfg.StateStore.(ReadableStateStore)
	nonDestructive := readable && p.cfg.RateLimiter != nil

	var (
		raw string
		err error
	)
	if nonDestructive {
		raw, err = rs.Get(ctx, key)
	} else {
		raw, err = p.cfg.StateStore.Pop(ctx, key)
	}
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, ErrStateInvalid
	}
	var state pendingMFAState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		if nonDestructive {
			_, _ = p.cfg.StateStore.Pop(ctx, key)
		}
		return nil, ErrStateInvalid
	}
	if !now.Before(state.ExpiresAt) {
		if nonDestructive {
			_, _ = p.cfg.StateStore.Pop(ctx, key)
		}
		return nil, ErrStateInvalid
	}
	remainingTTL := state.ExpiresAt.Sub(now)

	// Re-store untouched on binding mismatch when popped so a stray token cannot wipe the owner's pending ceremony.
	if subtle.ConstantTimeCompare([]byte(req.BindingToken), []byte(state.BindingToken)) != 1 {
		if !nonDestructive {
			_ = p.cfg.StateStore.Set(ctx, key, raw, remainingTTL)
		}
		return nil, ErrStateInvalid
	}

	clientIP := req.ClientIP
	if clientIP == "" {
		clientIP = state.ClientIP
	}
	userAgent := req.UserAgent
	if userAgent == "" {
		userAgent = state.UserAgent
	}

	if err := p.reserveMFARateLimit(ctx, state.Subject, clientIP); err != nil {
		if !nonDestructive {
			_ = p.cfg.StateStore.Set(ctx, key, raw, remainingTTL)
		}
		EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
			Type:      AuditMFAFailed,
			Timestamp: now,
			Subject:   state.Subject,
			Method:    req.Factor.Method,
			IP:        clientIP,
			Reason:    "rate_limited",
		})
		return nil, err
	}

	var challengeDec RateDecision
	if nonDestructive {
		var rlErr error
		challengeDec, rlErr = p.cfg.RateLimiter.Reserve(ctx, MFARateScopeChallenge, req.ChallengeID, RatePolicy{
			Limit:      state.MaxAttempts,
			Window:     remainingTTL,
			FailClosed: true,
		})
		if rlErr != nil {
			EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
				Type:      AuditMFAFailed,
				Timestamp: now,
				Subject:   state.Subject,
				Method:    req.Factor.Method,
				IP:        clientIP,
				Reason:    "rate_limited",
			})
			return nil, ErrRateLimited.Wrap(rlErr)
		}
		if !challengeDec.Allowed {
			EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
				Type:      AuditMFAFailed,
				Timestamp: now,
				Subject:   state.Subject,
				Method:    req.Factor.Method,
				IP:        clientIP,
				Reason:    "rate_limited",
			})
			return nil, ErrRateLimited.WithRetryAfter(remainingTTL)
		}
	}

	if err := p.verifyFactor(ctx, state.Subject, req.Factor); err != nil {
		EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
			Type:      AuditMFAFailed,
			Timestamp: now,
			Subject:   state.Subject,
			Method:    req.Factor.Method,
			IP:        clientIP,
			Reason:    err.Error(),
		})
		if nonDestructive {
			if challengeDec.Remaining <= 0 {
				_, _ = p.cfg.StateStore.Pop(ctx, key)
				return nil, ErrRateLimited.WithRetryAfter(remainingTTL)
			}
			return nil, err
		}
		state.Attempts++
		if state.Attempts >= state.MaxAttempts {
			return nil, ErrRateLimited.WithRetryAfter(remainingTTL)
		}
		if updated, mErr := json.Marshal(state); mErr == nil {
			_ = p.cfg.StateStore.Set(ctx, key, string(updated), remainingTTL)
		}
		return nil, err
	}

	if nonDestructive {
		consumed, popErr := p.cfg.StateStore.Pop(ctx, key)
		if popErr != nil {
			return nil, popErr
		}
		if consumed == "" {
			return nil, ErrStateInvalid
		}
	}

	if p.cfg.RateLimiter != nil {
		_ = p.cfg.RateLimiter.Reset(ctx, MFARateScopeSub, state.Subject)
		if nonDestructive {
			_ = p.cfg.RateLimiter.Reset(ctx, MFARateScopeChallenge, req.ChallengeID)
		}
	}
	EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
		Type:      AuditMFASuccess,
		Timestamp: now,
		Subject:   state.Subject,
		Method:    req.Factor.Method,
		IP:        clientIP,
	})

	if p.cfg.AccountPolicy != nil {
		if err := p.cfg.AccountPolicy.Evaluate(ctx, state.Subject, state.Method, clientIP); err != nil {
			EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
				Type:      AuditLoginFailed,
				Timestamp: now,
				Subject:   state.Subject,
				Method:    state.Method,
				IP:        clientIP,
				Reason:    err.Error(),
			})
			return &PipelineOutcome{Status: StatusDenied, Error: err}, err
		}
	}

	amr := appendUnique(slices.Clone(state.AMR), req.Factor.Method)
	return p.issueOutcome(ctx, now, state.Subject, state.Method, state.SessionType, amr, state.Roles, clientIP, userAgent, state.AccessTTL, state.RefreshTTL, state.MaxAuthTime, state.Claims, nil)
}

func (p *Pipeline) issueOutcome(ctx context.Context, now time.Time, subject, method, sessionType string, amr, roles []string, clientIP, userAgent string, accessTTL, refreshTTL time.Duration, maxAuthTime time.Time, claims map[string]any, extra any) (*PipelineOutcome, error) {
	authTime := now
	if !maxAuthTime.IsZero() && maxAuthTime.Before(authTime) {
		authTime = maxAuthTime
	}
	pair, err := p.cfg.SessionManager.Issue(ctx, IssueParams{
		Subject:     subject,
		SessionType: sessionType,
		AuthTime:    authTime,
		AMR:         amr,
		Roles:       roles,
		AccessTTL:   accessTTL,
		RefreshTTL:  refreshTTL,
		ClientIP:    clientIP,
		UserAgent:   userAgent,
		Claims:      claims,
		Extra:       extra,
	})
	if err != nil {
		return nil, err
	}
	EmitAudit(ctx, p.cfg.AuditSink, AuditEvent{
		Type:        AuditLoginSuccess,
		Timestamp:   now,
		Subject:     subject,
		SessionID:   pair.SessionID,
		SessionType: pair.SessionType,
		Method:      method,
		IP:          clientIP,
	})
	return &PipelineOutcome{
		Status: StatusIssued,
		Tokens: pair,
	}, nil
}

func (p *Pipeline) reserveMFARateLimit(ctx context.Context, subject, clientIP string) error {
	if p.cfg.RateLimiter == nil {
		return nil
	}
	if err := checkRateLimit(ctx, p.cfg.RateLimiter, MFARateScopeSub, subject, p.cfg.MFARatePolicy); err != nil {
		return err
	}
	if normIP := NormalizeRateLimitIP(clientIP); normIP != "" {
		if err := checkRateLimit(ctx, p.cfg.RateLimiter, MFARateScopeIP, normIP, p.cfg.MFAIPRatePolicy); err != nil {
			return err
		}
	}
	return nil
}

func checkRateLimit(ctx context.Context, rl RateLimiter, scope, key string, policy RatePolicy) error {
	dec, err := rl.Reserve(ctx, scope, key, policy)
	if err != nil {
		if policy.FailClosed {
			return ErrRateLimited.Wrap(err)
		}
		return nil
	}
	if !dec.Allowed {
		return ErrRateLimited.WithRetryAfter(dec.RetryAfter)
	}
	return nil
}

func (p *Pipeline) verifyFactor(ctx context.Context, subject string, factor MFAFactor) error {
	if factor.Method == "" {
		return ErrMFAInvalid
	}
	verifier, ok := p.cfg.MFAVerifiers[factor.Method]
	if !ok || verifier == nil {
		return ErrMFAInvalid
	}
	if err := verifier.Verify(ctx, subject, factor); err != nil {
		var ae *AuthError
		if errors.As(err, &ae) {
			return err
		}
		return ErrMFAInvalid.Wrap(err)
	}
	return nil
}

func appendUnique(items []string, val string) []string {
	if val == "" || slices.Contains(items, val) {
		return items
	}
	return append(items, val)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
