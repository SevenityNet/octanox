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

	// Concurrent valid submissions: exactly one wins atomic Pop, all others fail cleanly.
	var winners, rejectedCount atomic.Int32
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
			} else if errors.Is(err, ErrStateInvalid) || errors.Is(err, ErrRateLimited) {
				rejectedCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 || rejectedCount.Load() != 3 {
		t.Fatalf("expected 1 winner and 3 rejected, got winners=%d rejected=%d", winners.Load(), rejectedCount.Load())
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
	} else {
		var ae *AuthError
		if !errors.As(err, &ae) || ae.RetryAfter <= 0 {
			t.Fatalf("attempt 2 (max): expected RetryAfter > 0, got %+v", ae)
		}
	}
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  out2.Challenge.ChallengeID,
		BindingToken: out2.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "123456"},
	}); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("after max attempts state must be deleted, got %v", err)
	}
}

type countingReadableStateStore struct {
	*MemoryStateStore
	pops atomic.Int32
}

func (s *countingReadableStateStore) Pop(ctx context.Context, key string) (string, error) {
	s.pops.Add(1)
	return s.MemoryStateStore.Pop(ctx, key)
}

type gatedMFAVerifier struct {
	validCode  string
	badEntered chan struct{}
	badRelease chan struct{}
}

func (v *gatedMFAVerifier) Verify(_ context.Context, _ string, factor MFAFactor) error {
	if factor.Code == v.validCode {
		return nil
	}
	if v.badEntered != nil {
		close(v.badEntered)
		<-v.badRelease
	}
	return ErrMFAInvalid
}

func TestPipeline_MFAIPRatePolicyAndNonDestructivePending(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	sm, _ := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		Now:          func() time.Time { return now },
	})
	memStore := NewMemoryStateStore()
	memStore.now = func() time.Time { return now }
	countingStore := &countingReadableStateStore{MemoryStateStore: memStore}
	rl := NewMemoryRateLimiter()
	rl.Now = func() time.Time { return now }

	verifier := &stubMFAVerifier{validCode: "654321"}
	pipe, err := NewPipeline(PipelineConfig{
		MFAVerifiers:       map[string]MFAVerifier{"totp": verifier},
		StateStore:         countingStore,
		RateLimiter:        rl,
		MFARatePolicy:      RatePolicy{Limit: 2, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		MFAIPRatePolicy:    RatePolicy{Limit: 5, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		SessionManager:     sm,
		PendingTTL:         5 * time.Minute,
		MaxPendingAttempts: 3,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	ctx := context.Background()
	natIP := "198.51.100.77"

	// Distinct subjects behind one NAT IP exceed MFARatePolicy.Limit (2) without tripping MFAIPRatePolicy (5).
	for range 3 {
		out, err := pipe.Complete(ctx, PrimaryResult{
			Subject:     uuid.New().String(),
			Method:      "password",
			ClientIP:    natIP,
			MFAEnrolled: true,
			InlineMFA:   &MFAFactor{Method: "totp", Code: "654321"},
		})
		if err != nil || out.Status != StatusIssued {
			t.Fatalf("expected NAT user MFA login to succeed, got out=%+v err=%v", out, err)
		}
	}

	// Per-subject brute force is still blocked at MFARatePolicy.Limit (2) on a fresh IP.
	victim := uuid.New().String()
	for range 2 {
		if _, err := pipe.Complete(ctx, PrimaryResult{
			Subject:     victim,
			Method:      "password",
			ClientIP:    "203.0.113.5",
			MFAEnrolled: true,
			InlineMFA:   &MFAFactor{Method: "totp", Code: "000000"},
		}); !errors.Is(err, ErrMFAInvalid) {
			t.Fatalf("expected ErrMFAInvalid, got %v", err)
		}
	}
	if _, err := pipe.Complete(ctx, PrimaryResult{
		Subject:     victim,
		Method:      "password",
		ClientIP:    "203.0.113.5",
		MFAEnrolled: true,
		InlineMFA:   &MFAFactor{Method: "totp", Code: "654321"},
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected per-subject ErrRateLimited, got %v", err)
	}

	// Exhausting MFAIPRatePolicy (2 remaining on natIP, then 6th blocked) rate-limits even a fresh subject.
	for range 2 {
		if _, err := pipe.Complete(ctx, PrimaryResult{
			Subject:     uuid.New().String(),
			Method:      "password",
			ClientIP:    natIP,
			MFAEnrolled: true,
			InlineMFA:   &MFAFactor{Method: "totp", Code: "654321"},
		}); err != nil {
			t.Fatalf("expected attempt within IP budget to succeed, got %v", err)
		}
	}
	if _, err := pipe.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "password",
		ClientIP:    natIP,
		MFAEnrolled: true,
		InlineMFA:   &MFAFactor{Method: "totp", Code: "654321"},
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected MFAIPRatePolicy ErrRateLimited, got %v", err)
	}

	// Non-destructive ReadableStateStore: wrong binding token and rate-limited calls never call Pop.
	pendingOut, err := pipe.Complete(ctx, PrimaryResult{
		Subject:     victim,
		Method:      "password",
		ClientIP:    "203.0.113.5",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil {
		t.Fatalf("Complete pending: %v", err)
	}
	countingStore.pops.Store(0)
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  pendingOut.Challenge.ChallengeID,
		BindingToken: "wrong-binding",
		Factor:       MFAFactor{Method: "totp", Code: "654321"},
	}); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("expected ErrStateInvalid on wrong binding token, got %v", err)
	}
	if _, err := pipe.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  pendingOut.Challenge.ChallengeID,
		BindingToken: pendingOut.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "654321"},
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited for blocked subject, got %v", err)
	}
	if pops := countingStore.pops.Load(); pops != 0 {
		t.Fatalf("expected zero Pop calls on wrong binding token and rate limit, got %d", pops)
	}

	// Concurrent valid submissions with headroom: strictly 1 winner and 3 ErrStateInvalid on atomic Pop.
	rlHigh := NewMemoryRateLimiter()
	rlHigh.Now = func() time.Time { return now }
	pipeHigh, err := NewPipeline(PipelineConfig{
		MFAVerifiers:       map[string]MFAVerifier{"totp": verifier},
		StateStore:         countingStore,
		RateLimiter:        rlHigh,
		MFARatePolicy:      RatePolicy{Limit: 10, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		SessionManager:     sm,
		PendingTTL:         5 * time.Minute,
		MaxPendingAttempts: 5,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline high: %v", err)
	}
	chOut, err := pipeHigh.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "password",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil {
		t.Fatalf("Complete high: %v", err)
	}
	var winners, invalidCount atomic.Int32
	var wg sync.WaitGroup
	wg.Add(4)
	for range 4 {
		go func() {
			defer wg.Done()
			res, err := pipeHigh.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
				ChallengeID:  chOut.Challenge.ChallengeID,
				BindingToken: chOut.Challenge.BindingToken,
				Factor:       MFAFactor{Method: "totp", Code: "654321"},
			})
			if err == nil && res.Status == StatusIssued {
				winners.Add(1)
			} else if errors.Is(err, ErrStateInvalid) {
				invalidCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 || invalidCount.Load() != 3 {
		t.Fatalf("expected 1 winner and 3 ErrStateInvalid, got winners=%d invalid=%d", winners.Load(), invalidCount.Load())
	}

	// Concurrent guesses on one challenge are capped at MaxPendingAttempts before verifyFactor runs.
	pipeCap, err := NewPipeline(PipelineConfig{
		MFAVerifiers:       map[string]MFAVerifier{"totp": verifier},
		StateStore:         countingStore,
		RateLimiter:        rlHigh,
		MFARatePolicy:      RatePolicy{Limit: 10, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		SessionManager:     sm,
		PendingTTL:         5 * time.Minute,
		MaxPendingAttempts: 3,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline cap: %v", err)
	}
	capOut, err := pipeCap.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "password",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil {
		t.Fatalf("Complete cap: %v", err)
	}
	callsBeforeCap := verifier.calls.Load()
	var capWG sync.WaitGroup
	capWG.Add(6)
	for range 6 {
		go func() {
			defer capWG.Done()
			_, _ = pipeCap.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
				ChallengeID:  capOut.Challenge.ChallengeID,
				BindingToken: capOut.Challenge.BindingToken,
				Factor:       MFAFactor{Method: "totp", Code: "000000"},
			})
		}()
	}
	capWG.Wait()
	if got := verifier.calls.Load() - callsBeforeCap; got != 3 {
		t.Fatalf("expected strictly 3 verifier calls for MaxPendingAttempts=3 under concurrency, got %d", got)
	}

	// Concurrent wrong + valid submits must not cause spurious ErrStateInvalid or resurrect a popped challenge.
	gated := &gatedMFAVerifier{
		validCode:  "654321",
		badEntered: make(chan struct{}),
		badRelease: make(chan struct{}),
	}
	pipeRace, err := NewPipeline(PipelineConfig{
		MFAVerifiers:       map[string]MFAVerifier{"totp": gated},
		StateStore:         countingStore,
		RateLimiter:        rlHigh,
		MFARatePolicy:      RatePolicy{Limit: 10, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		SessionManager:     sm,
		PendingTTL:         5 * time.Minute,
		MaxPendingAttempts: 3,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline race: %v", err)
	}
	raceOut, err := pipeRace.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "password",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil {
		t.Fatalf("Complete race: %v", err)
	}
	badDone := make(chan error, 1)
	go func() {
		_, err := pipeRace.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
			ChallengeID:  raceOut.Challenge.ChallengeID,
			BindingToken: raceOut.Challenge.BindingToken,
			Factor:       MFAFactor{Method: "totp", Code: "000000"},
		})
		badDone <- err
	}()
	<-gated.badEntered

	validRes, err := pipeRace.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  raceOut.Challenge.ChallengeID,
		BindingToken: raceOut.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "654321"},
	})
	if err != nil || validRes.Status != StatusIssued {
		t.Fatalf("expected concurrent valid submit to succeed, got res=%+v err=%v", validRes, err)
	}
	close(gated.badRelease)
	if badErr := <-badDone; !errors.Is(badErr, ErrMFAInvalid) {
		t.Fatalf("expected concurrent wrong submit to return ErrMFAInvalid, got %v", badErr)
	}
	if _, err := pipeRace.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  raceOut.Challenge.ChallengeID,
		BindingToken: raceOut.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "654321"},
	}); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("expected popped challenge to stay deleted (not resurrected), got %v", err)
	}

	// Non-readable OAuthStateStore fallback also sets RetryAfter on MaxPendingAttempts.
	rawMem := NewMemoryStateStore()
	rawMem.now = func() time.Time { return now }
	popOnlyStore := NewFuncStateStore(rawMem.Set, rawMem.Pop)
	pipeFallback, err := NewPipeline(PipelineConfig{
		MFAVerifiers:       map[string]MFAVerifier{"totp": verifier},
		StateStore:         popOnlyStore,
		RateLimiter:        rlHigh,
		MFARatePolicy:      RatePolicy{Limit: 10, Window: time.Minute, BlockDuration: 5 * time.Minute, FailClosed: true},
		SessionManager:     sm,
		PendingTTL:         5 * time.Minute,
		MaxPendingAttempts: 1,
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewPipeline fallback: %v", err)
	}
	fbOut, err := pipeFallback.Complete(ctx, PrimaryResult{
		Subject:     uuid.New().String(),
		Method:      "password",
		MFAEnrolled: true,
		MFAMethods:  []string{"totp"},
	})
	if err != nil {
		t.Fatalf("Complete fallback: %v", err)
	}
	if _, err := pipeFallback.VerifyPendingMFA(ctx, VerifyPendingMFARequest{
		ChallengeID:  fbOut.Challenge.ChallengeID,
		BindingToken: fbOut.Challenge.BindingToken,
		Factor:       MFAFactor{Method: "totp", Code: "bad"},
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("fallback max attempts: expected ErrRateLimited, got %v", err)
	} else {
		var ae *AuthError
		if !errors.As(err, &ae) || ae.RetryAfter <= 0 {
			t.Fatalf("fallback max attempts: expected RetryAfter > 0, got %+v", ae)
		}
	}
}
