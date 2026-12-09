package auth

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type RatePolicy struct {
	Limit         int
	Window        time.Duration
	BlockDuration time.Duration
	FailClosed    bool
}

type RateDecision struct {
	Allowed    bool
	Remaining  int
	RetryAfter time.Duration
}

type RateLimiter interface {
	Reserve(ctx context.Context, scope, key string, policy RatePolicy) (RateDecision, error)
	Reset(ctx context.Context, scope, key string) error
}

// NormalizeRateLimitIP groups IPv6 clients by /64 prefix so rotating interface IDs cannot bypass rate limits.
func NormalizeRateLimitIP(rawIP string) string {
	s := strings.TrimSpace(rawIP)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return prefix.Masked().String()
}

type rateEntry struct {
	count        int
	windowEnd    time.Time
	blockedUntil time.Time
}

const defaultRateLimiterMaxEntries = 10000

type MemoryRateLimiter struct {
	mu         sync.Mutex
	entries    map[string]rateEntry
	Now        func() time.Time
	MaxEntries int
	ops        int
}

func NewMemoryRateLimiter() *MemoryRateLimiter {
	return &MemoryRateLimiter{
		entries:    make(map[string]rateEntry),
		Now:        time.Now,
		MaxEntries: defaultRateLimiterMaxEntries,
	}
}

func (l *MemoryRateLimiter) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *MemoryRateLimiter) Reserve(_ context.Context, scope, key string, policy RatePolicy) (RateDecision, error) {
	if policy.Limit <= 0 || policy.Window <= 0 {
		return RateDecision{Allowed: true}, nil
	}
	now := l.now()
	composite := scope + "\x00" + key

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.entries == nil {
		l.entries = make(map[string]rateEntry)
	}
	l.ops++
	maxEntries := l.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultRateLimiterMaxEntries
	}
	if l.ops%64 == 0 || len(l.entries) >= maxEntries {
		l.sweepLocked(now, maxEntries, composite)
	}

	e, exists := l.entries[composite]
	if exists && now.Before(e.blockedUntil) {
		return RateDecision{Allowed: false, Remaining: 0, RetryAfter: e.blockedUntil.Sub(now)}, nil
	}
	if !exists || !now.Before(e.windowEnd) {
		e = rateEntry{
			count:     1,
			windowEnd: now.Add(policy.Window),
		}
		l.entries[composite] = e
		return RateDecision{Allowed: true, Remaining: policy.Limit - 1}, nil
	}
	if e.count >= policy.Limit {
		retryAfter := e.windowEnd.Sub(now)
		if policy.BlockDuration > 0 {
			e.blockedUntil = now.Add(policy.BlockDuration)
			retryAfter = policy.BlockDuration
		}
		l.entries[composite] = e
		return RateDecision{Allowed: false, Remaining: 0, RetryAfter: retryAfter}, nil
	}
	e.count++
	l.entries[composite] = e
	return RateDecision{Allowed: true, Remaining: policy.Limit - e.count}, nil
}

func (l *MemoryRateLimiter) Reset(_ context.Context, scope, key string) error {
	l.mu.Lock()
	delete(l.entries, scope+"\x00"+key)
	l.mu.Unlock()
	return nil
}

func (l *MemoryRateLimiter) sweepLocked(now time.Time, maxEntries int, keepKey string) {
	for k, e := range l.entries {
		if !now.Before(e.windowEnd) && !now.Before(e.blockedUntil) {
			delete(l.entries, k)
		}
	}
	if _, exists := l.entries[keepKey]; exists || len(l.entries) < maxEntries {
		return
	}
	var oldestKey string
	var oldestExpiry time.Time
	for k, e := range l.entries {
		exp := e.windowEnd
		if e.blockedUntil.After(exp) {
			exp = e.blockedUntil
		}
		if oldestKey == "" || exp.Before(oldestExpiry) {
			oldestKey = k
			oldestExpiry = exp
		}
	}
	if oldestKey != "" {
		delete(l.entries, oldestKey)
	}
}
