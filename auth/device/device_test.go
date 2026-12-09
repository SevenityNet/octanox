package device

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevenitynet/octanox/auth"
)

type countingStateStore struct {
	inner auth.OAuthStateStore
	pops  atomic.Int64
}

func (c *countingStateStore) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return c.inner.Set(ctx, key, value, ttl)
}

func (c *countingStateStore) Pop(ctx context.Context, key string) (string, error) {
	c.pops.Add(1)
	return c.inner.Pop(ctx, key)
}

func newTestDeviceService(t *testing.T, clock *time.Time, policy auth.RatePolicy) (*Service, *countingStateStore, *[]auth.AuditEvent) {
	t.Helper()
	nowFn := func() time.Time { return *clock }
	store := &countingStateStore{inner: auth.NewMemoryStateStore()}
	rl := auth.NewMemoryRateLimiter()
	rl.Now = nowFn

	sm, err := auth.NewSessionManager(auth.SessionConfig{
		AccessSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:          nowFn,
	})
	if err != nil {
		t.Fatalf("NewSessionManager failed: %v", err)
	}
	pipe, err := auth.NewPipeline(auth.PipelineConfig{
		SessionManager: sm,
		StateStore:     store,
		RateLimiter:    rl,
		Now:            nowFn,
	})
	if err != nil {
		t.Fatalf("NewPipeline failed: %v", err)
	}
	var events []auth.AuditEvent
	var auditMu sync.Mutex
	svc, err := NewService(Config{
		StateStore:  store,
		RateLimiter: rl,
		RatePolicy:  policy,
		Pipeline:    pipe,
		Audit: func(_ context.Context, e auth.AuditEvent) {
			auditMu.Lock()
			events = append(events, e)
			auditMu.Unlock()
		},
		PullTTL:      5 * time.Minute,
		HandoffTTL:   2 * time.Minute,
		PollInterval: 3 * time.Second,
		Now:          nowFn,
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	return svc, store, &events
}

func TestDevicePullFlowFreshnessBindingAndConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	svc, _, events := newTestDeviceService(t, &now, auth.RatePolicy{Limit: 100, Window: time.Minute, FailClosed: true})
	ctx := context.Background()

	start, err := svc.StartPull(ctx, "native", "client-binding-1")
	if err != nil {
		t.Fatalf("StartPull failed: %v", err)
	}
	if len(start.DeviceCode) != 64 || len(start.UserCode) != 9 || start.UserCode[4] != '-' {
		t.Fatalf("unexpected generated codes: device=%q user=%q", start.DeviceCode, start.UserCode)
	}

	// Wrong client binding while pending returns ErrUnauthorized.
	if _, err := svc.PollPull(ctx, start.DeviceCode, "wrong-binding", "203.0.113.10"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("wrong binding while pending: got %v, want ErrUnauthorized", err)
	}

	// Correct binding while pending returns PollPending.
	pollRes, err := svc.PollPull(ctx, start.DeviceCode, "client-binding-1", "203.0.113.10")
	if err != nil || pollRes.Status != PollPending {
		t.Fatalf("pending poll: got (%+v, %v)", pollRes, err)
	}

	// Stale approver must be rejected with ErrSessionNotFresh without consuming the user code.
	staleApprover := &auth.Principal{
		Subject:  "user-1",
		AuthTime: now.Add(-10 * time.Minute),
		AMR:      []string{"pwd", "totp"},
		Roles:    []string{"member"},
	}
	if err := svc.ApprovePull(ctx, start.UserCode, staleApprover, 5*time.Minute, "198.51.100.1"); !errors.Is(err, auth.ErrSessionNotFresh) {
		t.Fatalf("stale approver: got %v, want ErrSessionNotFresh", err)
	}

	// Fresh approver succeeds (also verifying lowercase without hyphen normalization).
	approverAuthTime := now.Add(-2 * time.Minute)
	freshApprover := &auth.Principal{
		Subject:   "user-1",
		SessionID: "sess-browser-1",
		AuthTime:  approverAuthTime,
		AMR:       []string{"pwd", "totp"},
		Roles:     []string{"member"},
	}
	unformattedCode := strings.ToLower(strings.ReplaceAll(start.UserCode, "-", ""))
	if err := svc.ApprovePull(ctx, unformattedCode, freshApprover, 5*time.Minute, "198.51.100.1"); err != nil {
		t.Fatalf("ApprovePull failed: %v", err)
	}

	// Second approval on same user code must fail (atomic transition).
	if err := svc.ApprovePull(ctx, start.UserCode, freshApprover, 5*time.Minute, "198.51.100.1"); !errors.Is(err, auth.ErrStateInvalid) {
		t.Fatalf("second approve: got %v, want ErrStateInvalid", err)
	}

	// Wrong client binding after approval must fail WITHOUT burning the approved code.
	if _, err := svc.PollPull(ctx, start.DeviceCode, "attacker-binding", "203.0.113.99"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("wrong binding after approval: got %v, want ErrUnauthorized", err)
	}

	// Advance clock before redemption to verify monotonic auth_time clamping.
	now = now.Add(90 * time.Second)

	// Concurrent PollPull: exactly one goroutine redeems the approved code.
	const workers = 16
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var gotOutcome *auth.PipelineOutcome
	var outMu sync.Mutex

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := svc.PollPull(ctx, start.DeviceCode, "client-binding-1", "203.0.113.10")
			if err == nil && res != nil && res.Status == PollApproved {
				succeeded.Add(1)
				outMu.Lock()
				gotOutcome = res.Outcome
				outMu.Unlock()
			}
		}()
	}
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent redemption, got %d", succeeded.Load())
	}
	if gotOutcome == nil || gotOutcome.Status != auth.StatusIssued || gotOutcome.Tokens == nil {
		t.Fatalf("unexpected outcome: %+v", gotOutcome)
	}
	if gotOutcome.Tokens.SessionType != "native" {
		t.Fatalf("session type = %q, want native", gotOutcome.Tokens.SessionType)
	}
	if !gotOutcome.Tokens.AuthTime.Equal(approverAuthTime) {
		t.Fatalf("auth_time = %v, want clamped approver auth_time %v", gotOutcome.Tokens.AuthTime, approverAuthTime)
	}
	if len(*events) != 1 || (*events)[0].Type != auth.AuditDeviceApproved {
		t.Fatalf("expected AuditDeviceApproved event, got %+v", *events)
	}
}

func TestDeviceHandoffFlowAndSingleUse(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	svc, _, events := newTestDeviceService(t, &now, auth.RatePolicy{Limit: 100, Window: time.Minute, FailClosed: true})
	ctx := context.Background()

	stale := &auth.Principal{Subject: "user-2", AuthTime: now.Add(-15 * time.Minute)}
	if _, err := svc.CreateHandoff(ctx, stale, 5*time.Minute, "native", "198.51.100.2"); !errors.Is(err, auth.ErrSessionNotFresh) {
		t.Fatalf("stale CreateHandoff: got %v, want ErrSessionNotFresh", err)
	}

	approverAuthTime := now.Add(-1 * time.Minute)
	fresh := &auth.Principal{
		Subject:   "user-2",
		SessionID: "sess-2",
		AuthTime:  approverAuthTime,
		AMR:       []string{"hwk", "uv"},
		Roles:     []string{"admin"},
	}
	handoff, err := svc.CreateHandoff(ctx, fresh, 5*time.Minute, "native", "198.51.100.2")
	if err != nil {
		t.Fatalf("CreateHandoff failed: %v", err)
	}
	if len(handoff.Code) != 64 {
		t.Fatalf("expected 64-char hex handoff code, got len %d", len(handoff.Code))
	}

	// Advance clock by 30s (still within 2m TTL) and race 16 concurrent redemptions.
	now = now.Add(30 * time.Second)
	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var gotOutcome *auth.PipelineOutcome
	var mu sync.Mutex
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := svc.RedeemHandoff(ctx, handoff.Code, "203.0.113.20", "DesktopApp/1.0")
			if err == nil && out != nil && out.Status == auth.StatusIssued {
				succeeded.Add(1)
				mu.Lock()
				gotOutcome = out
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent handoff redemption, got %d", succeeded.Load())
	}
	if gotOutcome.Tokens.SessionType != "native" || !gotOutcome.Tokens.AuthTime.Equal(approverAuthTime) {
		t.Fatalf("unexpected handoff token metadata: %+v", gotOutcome.Tokens)
	}
	if len(*events) != 1 || (*events)[0].Type != auth.AuditDeviceApproved {
		t.Fatalf("expected AuditDeviceApproved event, got %+v", *events)
	}

	// Expired handoff must be rejected via injected clock.
	fresh2 := &auth.Principal{Subject: "user-2", AuthTime: now}
	expCode, err := svc.CreateHandoff(ctx, fresh2, 5*time.Minute, "native", "198.51.100.2")
	if err != nil {
		t.Fatalf("second CreateHandoff failed: %v", err)
	}
	now = now.Add(3 * time.Minute)
	if _, err := svc.RedeemHandoff(ctx, expCode.Code, "203.0.113.20", "DesktopApp/1.0"); !errors.Is(err, auth.ErrStateInvalid) {
		t.Fatalf("expired handoff: got %v, want ErrStateInvalid", err)
	}
}

func TestDeviceRateLimitReservedBeforeLookup(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	svc, store, _ := newTestDeviceService(t, &now, auth.RatePolicy{
		Limit:         2,
		Window:        time.Minute,
		BlockDuration: 5 * time.Minute,
		FailClosed:    true,
	})
	ctx := context.Background()

	// Exhaust RedeemHandoff limit with 2 attempts; 3rd must fail with ErrRateLimited before calling StateStore.Pop.
	for i := 0; i < 2; i++ {
		_, _ = svc.RedeemHandoff(ctx, "nonexistent-code", "203.0.113.55", "ua")
	}
	popsBefore := store.pops.Load()
	_, err := svc.RedeemHandoff(ctx, "nonexistent-code", "203.0.113.55", "ua")
	if !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("3rd RedeemHandoff: got %v, want ErrRateLimited", err)
	}
	if store.pops.Load() != popsBefore {
		t.Fatalf("rate-limited RedeemHandoff still queried StateStore.Pop (before=%d after=%d)", popsBefore, store.pops.Load())
	}

	// Exhaust ApprovePull limit; 3rd must fail with ErrRateLimited before calling StateStore.Pop.
	approver := &auth.Principal{Subject: "user-rl", AuthTime: now}
	for i := 0; i < 2; i++ {
		_ = svc.ApprovePull(ctx, "ABCD-EFGH", approver, 5*time.Minute, "198.51.100.55")
	}
	popsBefore = store.pops.Load()
	err = svc.ApprovePull(ctx, "ABCD-EFGH", approver, 5*time.Minute, "198.51.100.55")
	if !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("3rd ApprovePull: got %v, want ErrRateLimited", err)
	}
	if store.pops.Load() != popsBefore {
		t.Fatalf("rate-limited ApprovePull still queried StateStore.Pop (before=%d after=%d)", popsBefore, store.pops.Load())
	}
}
