package auth

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"
)

type stubMFAVerifier struct {
	validCode string
	calls     atomic.Int32
}

func (v *stubMFAVerifier) Verify(_ context.Context, _ string, factor MFAFactor) error {
	v.calls.Add(1)
	if factor.Code != v.validCode {
		return ErrMFAInvalid
	}
	return nil
}

func TestPipeline_PerMethodMFAPolicyAndAccountChecks(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	sm, _ := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		Now:          func() time.Time { return now },
	})
	stateStore := NewMemoryStateStore()
	stateStore.now = func() time.Time { return now }

	policy := DefaultMFAPolicy()
	policy.SkipProviders["discord"] = true

	var auditTypes []string
	pipe, err := NewPipeline(PipelineConfig{
		AccountPolicy: AccountPolicyFunc(func(_ context.Context, subject, _, _ string) error {
			if subject == "banned-user" {
				return ErrBanned
			}
			return nil
		}),
		MFAPolicy:      &policy,
		StateStore:     stateStore,
		SessionManager: sm,
		AuditSink:      func(_ context.Context, e AuditEvent) { auditTypes = append(auditTypes, e.Type) },
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	ctx := context.Background()

	// Banned account denied before MFA or session issuance.
	out, err := pipe.Complete(ctx, PrimaryResult{Subject: "banned-user", Method: "password", MFAEnrolled: true})
	if !errors.Is(err, ErrBanned) || out.Status != StatusDenied {
		t.Fatalf("expected StatusDenied + ErrBanned, got out=%+v err=%v", out, err)
	}

	// Passkey with UV skips TOTP; passkey without UV requires MFA.
	out, err = pipe.Complete(ctx, PrimaryResult{
		Subject:             uuid.New().String(),
		Method:              "webauthn",
		AMR:                 []string{"hwk", "uv"},
		MFAEnrolled:         true,
		MFAAlreadySatisfied: true,
	})
	if err != nil || out.Status != StatusIssued {
		t.Fatalf("expected UV webauthn to issue immediately, got out=%+v err=%v", out, err)
	}

	out, err = pipe.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "webauthn",
		AMR:         []string{"hwk"},
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil || out.Status != StatusMFARequired {
		t.Fatalf("expected non-UV webauthn to require MFA, got out=%+v err=%v", out, err)
	}

	// OIDC RP skips local TOTP by default.
	out, err = pipe.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "oidcrp",
		MFAEnrolled: true,
	})
	if err != nil || out.Status != StatusIssued {
		t.Fatalf("expected oidcrp to skip local MFA, got out=%+v err=%v", out, err)
	}

	// Social defaults to requiring MFA unless provider is in SkipProviders.
	out, err = pipe.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "social",
		Provider:    "github",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil || out.Status != StatusMFARequired {
		t.Fatalf("expected social/github to require MFA, got out=%+v err=%v", out, err)
	}

	out, err = pipe.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "social",
		Provider:    "discord",
		MFAEnrolled: true,
	})
	if err != nil || out.Status != StatusIssued {
		t.Fatalf("expected social/discord (SkipProviders) to issue, got out=%+v err=%v", out, err)
	}

	// Password, device, and ldap all require MFA when enrolled.
	for _, method := range []string{"password", "device", "ldap"} {
		out, err = pipe.Complete(ctx, PrimaryResult{
			Subject:     uuid.New().String(),
			Method:      method,
			MFAEnrolled: true,
			MFAMethods:  []string{"totp"},
		})
		if err != nil || out.Status != StatusMFARequired {
			t.Fatalf("method %s: expected StatusMFARequired, got out=%+v err=%v", method, out, err)
		}
	}
}

func TestPipeline_InlineMFAAndPendingChallengeStateMachine(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	sm, _ := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		Now:          func() time.Time { return now },
	})
	stateStore := NewMemoryStateStore()
	stateStore.now = func() time.Time { return now }
	rl := NewMemoryRateLimiter()
	rl.Now = func() time.Time { return now }

	totpVerifier := &stubMFAVerifier{validCode: "123456"}
	if _, err := NewPipeline(PipelineConfig{
		MFAVerifiers:   map[string]MFAVerifier{"totp": totpVerifier},
		SessionManager: sm,
	}); err == nil {
		t.Fatal("expected NewPipeline to require RateLimiter when MFAVerifiers are configured")
	}

	pipe, err := NewPipeline(PipelineConfig{
		MFAVerifiers:       map[string]MFAVerifier{"totp": totpVerifier},
		StateStore:         stateStore,
		RateLimiter:        rl,
		MFARatePolicy:      RatePolicy{Limit: 3, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		SessionManager:     sm,
		PendingTTL:         5 * time.Minute,
		MaxPendingAttempts: 2,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	ctx := context.Background()
	sub := uuid.New().String()

	// Inline MFA reserves rate limit BEFORE verifier runs and issues session with merged AMR.
	for range 3 {
		if _, err := pipe.Complete(ctx, PrimaryResult{
			Subject:     sub,
			Method:      "password",
			AMR:         []string{"pwd"},
			ClientIP:    "2001:db8:abcd:1234::1",
			MFAEnrolled: true,
			InlineMFA:   &MFAFactor{Method: "totp", Code: "000000"},
		}); !errors.Is(err, ErrMFAInvalid) {
			t.Fatalf("expected ErrMFAInvalid, got %v", err)
		}
	}
	callsBeforeBlock := totpVerifier.calls.Load()
	if _, err := pipe.Complete(ctx, PrimaryResult{
		Subject:     sub,
		Method:      "password",
		ClientIP:    "2001:db8:abcd:1234::99",
		MFAEnrolled: true,
		InlineMFA:   &MFAFactor{Method: "totp", Code: "123456"},
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
	if totpVerifier.calls.Load() != callsBeforeBlock {
		t.Fatal("rate limiter must reject before calling MFAVerifier")
	}

	// Advance past block and test pending MFA challenge flow with MaxAuthTime clamping.
	now = now.Add(6 * time.Minute)
	clampedAuthTime := now.Add(-20 * time.Minute)
	out, err := pipe.Complete(ctx, PrimaryResult{
		Subject:     sub,
		Method:      "device",
		SessionType: "native",
		AMR:         []string{"pwd"},
		ClientIP:    "198.51.100.5",
		MaxAuthTime: clampedAuthTime,
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil || out.Status != StatusMFARequired || out.Challenge == nil {
		t.Fatalf("expected pending challenge, got out=%+v err=%v", out, err)
	}
	ch := out.Challenge

	// Wrong binding token rejected without wiping pending state.
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  ch.ChallengeID,
		BindingToken: "wrong-binding",
		Factor:       MFAFactor{Method: "totp", Code: "123456"},
	}); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("expected ErrStateInvalid for wrong binding token, got %v", err)
	}

	// Wrong code increments attempts without discarding pending state.
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  ch.ChallengeID,
		BindingToken: ch.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "999999"},
	}); !errors.Is(err, ErrMFAInvalid) {
		t.Fatalf("expected ErrMFAInvalid on first wrong code, got %v", err)
	}

	// Concurrent valid submissions: exactly one wins atomic Pop, all others fail ErrStateInvalid.
	var winners, invalidCount atomic.Int32
	var winOutcome *PipelineOutcome
	var winMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(4)
	for range 4 {
		go func() {
			defer wg.Done()
			res, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
				ChallengeID:  ch.ChallengeID,
				BindingToken: ch.BindingToken,
				Factor:       MFAFactor{Method: "totp", Code: "123456"},
			})
			if err == nil && res.Status == StatusIssued {
				winners.Add(1)
				winMu.Lock()
				winOutcome = res
				winMu.Unlock()
			} else if errors.Is(err, ErrStateInvalid) {
				invalidCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 || invalidCount.Load() != 3 {
		t.Fatalf("expected 1 winner and 3 ErrStateInvalid, got winners=%d invalid=%d", winners.Load(), invalidCount.Load())
	}
	if !winOutcome.Tokens.AuthTime.Equal(clampedAuthTime) {
		t.Fatalf("expected AuthTime clamped to %v, got %v", clampedAuthTime, winOutcome.Tokens.AuthTime)
	}
	if !slices.Contains(winOutcome.Tokens.AMR, "pwd") || !slices.Contains(winOutcome.Tokens.AMR, "totp") {
		t.Fatalf("expected merged AMR [pwd totp], got %v", winOutcome.Tokens.AMR)
	}

	// Hitting MaxPendingAttempts deletes pending state and returns ErrRateLimited.
	out2, err := pipe.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "password",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  out2.Challenge.ChallengeID,
		BindingToken: out2.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "bad1"},
	}); !errors.Is(err, ErrMFAInvalid) {
		t.Fatalf("attempt 1: expected ErrMFAInvalid, got %v", err)
	}
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  out2.Challenge.ChallengeID,
		BindingToken: out2.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "bad2"},
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("attempt 2 (max): expected ErrRateLimited, got %v", err)
	}
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  out2.Challenge.ChallengeID,
		BindingToken: out2.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "123456"},
	}); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("after max attempts state must be deleted, got %v", err)
	}
}
