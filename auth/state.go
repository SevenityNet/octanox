package auth

import (
	"context"
	"sync"
	"time"
)

// OAuthStateStore stores ephemeral OAuth2/ceremony values with atomic Pop to prevent replay.
type OAuthStateStore interface {
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	Pop(ctx context.Context, key string) (string, error)
}

// ReadableStateStore extends OAuthStateStore with a non-destructive read for polling flows.
type ReadableStateStore interface {
	OAuthStateStore
	Get(ctx context.Context, key string) (string, error)
}

type stateEntry struct {
	value     string
	expiresAt time.Time
}

const defaultStateStoreMaxEntries = 10000

// MemoryStateStore is an in-memory OAuthStateStore using lazy expiry and bounded periodic cleanup.
type MemoryStateStore struct {
	mu      sync.Mutex
	m       map[string]stateEntry
	now     func() time.Time
	ops     int
	maxSize int
}

func NewMemoryStateStore() *MemoryStateStore {
	return &MemoryStateStore{
		m:       make(map[string]stateEntry),
		now:     time.Now,
		maxSize: defaultStateStoreMaxEntries,
	}
}

func (s *MemoryStateStore) currentTime() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *MemoryStateStore) Set(_ context.Context, key, value string, ttl time.Duration) error {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.m == nil {
		s.m = make(map[string]stateEntry)
	}
	if ttl <= 0 {
		delete(s.m, key)
		return nil
	}
	s.ops++
	maxSize := s.maxSize
	if maxSize <= 0 {
		maxSize = defaultStateStoreMaxEntries
	}
	if s.ops%64 == 0 || len(s.m) >= maxSize {
		s.sweepLocked(now, maxSize, key)
	}
	s.m[key] = stateEntry{
		value:     value,
		expiresAt: now.Add(ttl),
	}
	return nil
}

func (s *MemoryStateStore) Get(_ context.Context, key string) (string, error) {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.m[key]
	if !ok {
		return "", nil
	}
	if !now.Before(entry.expiresAt) {
		delete(s.m, key)
		return "", nil
	}
	return entry.value, nil
}

func (s *MemoryStateStore) Pop(_ context.Context, key string) (string, error) {
	now := s.currentTime()
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.m[key]
	if !ok {
		return "", nil
	}
	delete(s.m, key)
	if !now.Before(entry.expiresAt) {
		return "", nil
	}
	return entry.value, nil
}

func (s *MemoryStateStore) sweepLocked(now time.Time, maxSize int, keepKey string) {
	for k, e := range s.m {
		if !now.Before(e.expiresAt) {
			delete(s.m, k)
		}
	}
	if _, exists := s.m[keepKey]; exists || len(s.m) < maxSize {
		return
	}
	var oldestKey string
	var oldestExp time.Time
	for k, e := range s.m {
		if oldestKey == "" || e.expiresAt.Before(oldestExp) {
			oldestKey = k
			oldestExp = e.expiresAt
		}
	}
	if oldestKey != "" {
		delete(s.m, oldestKey)
	}
}

// FuncStateStore adapts arbitrary set/pop functions (e.g. Redis GetDel) into an OAuthStateStore.
type FuncStateStore struct {
	setFn func(ctx context.Context, key, value string, ttl time.Duration) error
	popFn func(ctx context.Context, key string) (string, error)
}

func NewFuncStateStore(
	setFn func(ctx context.Context, key, value string, ttl time.Duration) error,
	popFn func(ctx context.Context, key string) (string, error),
) *FuncStateStore {
	return &FuncStateStore{setFn: setFn, popFn: popFn}
}

func (s *FuncStateStore) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return s.setFn(ctx, key, value, ttl)
}

func (s *FuncStateStore) Pop(ctx context.Context, key string) (string, error) {
	return s.popFn(ctx, key)
}

// ReadableFuncStateStore adapts set/get/pop functions into a ReadableStateStore.
type ReadableFuncStateStore struct {
	*FuncStateStore
	getFn func(ctx context.Context, key string) (string, error)
}

func NewReadableFuncStateStore(
	setFn func(ctx context.Context, key, value string, ttl time.Duration) error,
	getFn func(ctx context.Context, key string) (string, error),
	popFn func(ctx context.Context, key string) (string, error),
) *ReadableFuncStateStore {
	return &ReadableFuncStateStore{
		FuncStateStore: NewFuncStateStore(setFn, popFn),
		getFn:          getFn,
	}
}

func (s *ReadableFuncStateStore) Get(ctx context.Context, key string) (string, error) {
	return s.getFn(ctx, key)
}

var (
	_ ReadableStateStore = (*MemoryStateStore)(nil)
	_ ReadableStateStore = (*ReadableFuncStateStore)(nil)
)
