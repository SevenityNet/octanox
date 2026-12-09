package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/model"
	"golang.org/x/oauth2"
)

var testAccessSecret = []byte("0123456789abcdef0123456789abcdef")

type memSession struct {
	rec           SessionRecord
	currentHash   string
	previousHash  string
	previousUntil time.Time
	usedHashes    map[string]bool
	revoked       bool
}

type testSessionStore struct {
	mu          sync.Mutex
	sessions    map[string]*memSession
	graceWindow time.Duration
	rejectGrace bool
	revokedAll  map[string]int
	validateErr error
	validateFn  func(p *Principal, iat time.Time) (*Principal, error)
}

func newTestSessionStore(grace time.Duration) *testSessionStore {
	return &testSessionStore{
		sessions:    make(map[string]*memSession),
		graceWindow: grace,
		revokedAll:  make(map[string]int),
	}
}

func (s *testSessionStore) CreateSession(_ context.Context, rec SessionRecord, rawRefresh string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sid := uuid.New().String()
	rec.SessionID = sid
	h, _ := DefaultTokenHash(rawRefresh)
	s.sessions[sid] = &memSession{
		rec:         rec,
		currentHash: h,
		usedHashes:  make(map[string]bool),
	}
	return sid, nil
}

func (s *testSessionStore) RotateSession(_ context.Context, rawRefresh string, now time.Time, newRawRefresh string, nextTTL time.Duration) (*RotateResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, _ := DefaultTokenHash(rawRefresh)
	newH, _ := DefaultTokenHash(newRawRefresh)
	for _, sess := range s.sessions {
		if sess.currentHash == h {
			if sess.revoked {
				return &RotateResult{Match: MatchInvalid}, nil
			}
			if !now.Before(sess.rec.ExpiresAt) {
				return &RotateResult{Match: MatchExpired}, nil
			}
			if sess.previousHash != "" {
				sess.usedHashes[sess.previousHash] = true
			}
			sess.previousHash = sess.currentHash
			sess.previousUntil = now.Add(s.graceWindow)
			sess.currentHash = newH
			sess.rec.ExpiresAt = now.Add(nextTTL)
			return &RotateResult{Match: MatchCurrent, Session: sess.rec}, nil
		}
		if sess.previousHash == h {
			if sess.revoked {
				return &RotateResult{Match: MatchReused, Session: sess.rec}, nil
			}
			if now.Before(sess.previousUntil) {
				if s.rejectGrace {
					return &RotateResult{Match: MatchGraceRejected, Session: sess.rec}, nil
				}
				sess.currentHash = newH
				sess.rec.ExpiresAt = now.Add(nextTTL)
				return &RotateResult{Match: MatchGrace, Session: sess.rec}, nil
			}
			return &RotateResult{Match: MatchReused, Session: sess.rec}, nil
		}
		if sess.usedHashes[h] {
			return &RotateResult{Match: MatchReused, Session: sess.rec}, nil
		}
	}
	return &RotateResult{Match: MatchInvalid}, nil
}

func (s *testSessionStore) ValidateSession(_ context.Context, p *Principal, iat time.Time) (*Principal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.validateErr != nil {
		return nil, s.validateErr
	}
	if s.validateFn != nil {
		return s.validateFn(p, iat)
	}
	if p.SessionID != "" {
		sess, ok := s.sessions[p.SessionID]
		if !ok || sess.revoked {
			return nil, nil
		}
	}
	return p, nil
}

func (s *testSessionStore) RevokeSession(_ context.Context, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok {
		sess.revoked = true
	}
	return nil
}

func (s *testSessionStore) RevokeAllSessions(_ context.Context, subject string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revokedAll[subject]++
	for _, sess := range s.sessions {
		if sess.rec.Subject == subject {
			sess.revoked = true
		}
	}
	return nil
}

func (s *testSessionStore) UpdateAuthTime(_ context.Context, sessionID string, authTime time.Time, amr []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok {
		sess.rec.AuthTime = authTime
		sess.rec.AMR = append([]string(nil), amr...)
	}
	return nil
}

func TestSessionManager_SecretValidationAndJWTPinning(t *testing.T) {
	if _, err := NewSessionManager(SessionConfig{AccessSecret: []byte("too-short")}); err == nil {
		t.Fatal("expected error for access secret shorter than 32 bytes")
	}

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	sm, err := NewSessionManager(SessionConfig{
		AccessSecret:       testAccessSecret,
		Issuer:             "MTN-Media Auth",
		Audience:           "mtnmedia.group",
		AccessTTL:          15 * time.Minute,
		DefaultSessionType: "browser",
		Now:                func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}

	sign := func(method jwt.SigningMethod, claims jwt.MapClaims) string {
		s, err := jwt.NewWithClaims(method, claims).SignedString(testAccessSecret)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return s
	}

	exp := now.Add(time.Hour).Unix()
	badTokens := []struct {
		name  string
		token string
	}{
		{"HS384 rejected", sign(jwt.SigningMethodHS384, jwt.MapClaims{"iss": "MTN-Media Auth", "aud": "mtnmedia.group", "sub": "u1", "exp": exp})},
		{"wrong iss", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "other", "aud": "mtnmedia.group", "sub": "u1", "exp": exp})},
		{"wrong aud", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "MTN-Media Auth", "aud": "other", "sub": "u1", "exp": exp})},
		{"missing exp", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "MTN-Media Auth", "aud": "mtnmedia.group", "sub": "u1"})},
		{"missing sub", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "MTN-Media Auth", "aud": "mtnmedia.group", "exp": exp})},
	}
	for _, tc := range badTokens {
		if _, err := sm.ParseAccessToken(tc.token); err == nil {
			t.Errorf("%s: expected rejection, got nil", tc.name)
		}
	}

	// Pre-migration token missing st, auth_time, and amr must parse cleanly with safe defaults.
	legacyTok := sign(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": "MTN-Media Auth",
		"aud": "mtnmedia.group",
		"sub": "user-legacy",
		"exp": exp,
	})
	p, err := sm.ParseAccessToken(legacyTok)
	if err != nil {
		t.Fatalf("expected legacy token to parse, got %v", err)
	}
	if p.SessionType != "browser" || !p.AuthTime.IsZero() || len(p.AMR) != 0 {
		t.Fatalf("unexpected legacy defaults: %+v", p)
	}

	// Advance injected clock past exp to verify expiry deterministically.
	now = now.Add(2 * time.Hour)
	if _, err := sm.ParseAccessToken(legacyTok); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestSessionManager_RefreshRotationGraceReuseAndAuthTimeMonotonicity(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	store := newTestSessionStore(10 * time.Second)
	var events []AuditEvent

	sm, err := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		AccessTTL:    15 * time.Minute,
		RefreshTTL:   24 * time.Hour,
		Store:        store,
		Now:          func() time.Time { return now },
		Audit:        func(_ context.Context, e AuditEvent) { events = append(events, e) },
	})
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}

	ctx := context.Background()
	initialAuthTime := now.Add(-5 * time.Minute)
	pair1, err := sm.Issue(ctx, IssueParams{
		Subject:     uuid.New().String(),
		SessionType: "native",
		AuthTime:    initialAuthTime,
		AMR:         []string{"pwd", "totp"},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Normal rotation preserves SessionType and never advances AuthTime.
	now = now.Add(10 * time.Minute)
	pair2, err := sm.Refresh(ctx, pair1.RefreshToken, 24*time.Hour, "203.0.113.1")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if pair2.SessionType != "native" {
		t.Fatalf("expected session type native, got %q", pair2.SessionType)
	}
	if !pair2.AuthTime.Equal(initialAuthTime) {
		t.Fatalf("refresh must never advance AuthTime: want %v, got %v", initialAuthTime, pair2.AuthTime)
	}

	// Replay inside grace window succeeds on MatchGrace without revoking sessions.
	now = now.Add(3 * time.Second)
	pair3, err := sm.Refresh(ctx, pair1.RefreshToken, 24*time.Hour, "203.0.113.1")
	if err != nil {
		t.Fatalf("expected MatchGrace to allow grace replay, got %v", err)
	}
	if pair3.RefreshToken == pair2.RefreshToken {
		t.Fatal("expected fresh refresh token on grace rotation")
	}

	// Replay inside grace window when store returns MatchGraceRejected fails without mutating current token or revoking sessions.
	store.rejectGrace = true
	if _, err := sm.Refresh(ctx, pair1.RefreshToken, 24*time.Hour, "203.0.113.1"); !errors.Is(err, ErrRefreshReused) {
		t.Fatalf("expected ErrRefreshReused on MatchGraceRejected, got %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("MatchGraceRejected must not revoke all sessions or emit reuse audit, got events=%d", len(events))
	}
	// Legitimate client's current token (pair3) remains valid after MatchGraceRejected.
	if _, err := sm.Refresh(ctx, pair3.RefreshToken, 24*time.Hour, "203.0.113.1"); err != nil {
		t.Fatalf("expected current token to remain valid after MatchGraceRejected, got %v", err)
	}

	// Replay after grace window triggers reuse detection, revokes all sessions, and emits AuditRefreshReuse.
	now = now.Add(30 * time.Second)
	if _, err := sm.Refresh(ctx, pair1.RefreshToken, 24*time.Hour, "203.0.113.9"); !errors.Is(err, ErrRefreshReused) {
		t.Fatalf("expected ErrRefreshReused, got %v", err)
	}
	if len(events) != 1 || events[0].Type != AuditRefreshReuse {
		t.Fatalf("expected AuditRefreshReuse event, got %+v", events)
	}
	if store.revokedAll[events[0].Subject] != 1 {
		t.Fatalf("expected RevokeAllSessions to run once for subject %s", events[0].Subject)
	}
}

func TestGuards_SessionTypeFreshnessOriginAndSSEFlusher(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	sm, _ := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		Now:          func() time.Time { return now },
	})
	chain := NewChain(sm)

	r := gin.New()
	r.Use(chain.GinMiddleware(nil))
	r.GET("/browser-only", RequireSessionTypes(nil, "browser"), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
	r.GET("/fresh-only", requireFreshWithClock(nil, 5*time.Minute, func() time.Time { return now }), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
	r.GET("/sse", RequireAuth(nil), func(c *gin.Context) {
		if _, ok := c.Writer.(http.Flusher); !ok {
			c.Status(http.StatusInternalServerError)
			return
		}
		c.Writer.Flush()
		c.Status(http.StatusOK)
	})
	r.POST("/mutate", OriginGuard([]string{"https://app.example.com"}, OriginGuardOptions{
		CookieNames:            []string{"session"},
		RequireJSONContentType: true,
		ExemptPaths:            []string{"/exempt"},
	}), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	nativePair, _ := sm.Issue(context.Background(), IssueParams{
		Subject:     uuid.New().String(),
		SessionType: "native",
		AuthTime:    now.Add(-10 * time.Minute),
	})
	browserFreshPair, _ := sm.Issue(context.Background(), IssueParams{
		Subject:     uuid.New().String(),
		SessionType: "browser",
		AuthTime:    now.Add(-1 * time.Minute),
	})

	// Native session blocked on browser-only endpoint.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/browser-only", nil)
	req.Header.Set("Authorization", "Bearer "+nativePair.AccessToken)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "session_type_disallowed") {
		t.Fatalf("expected 403 session_type_disallowed, got %d %s", w.Code, w.Body.String())
	}

	// Stale auth_time rejected by RequireFresh; fresh auth_time allowed.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/fresh-only", nil)
	req.Header.Set("Authorization", "Bearer "+nativePair.AccessToken)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "session_not_fresh") {
		t.Fatalf("expected 403 session_not_fresh, got %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/fresh-only", nil)
	req.Header.Set("Authorization", "Bearer "+browserFreshPair.AccessToken)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for fresh session, got %d", w.Code)
	}

	// SSE http.Flusher preserved through ChainAuthenticator.GinMiddleware.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/sse", nil)
	req.Header.Set("Authorization", "Bearer "+browserFreshPair.AccessToken)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !w.Flushed {
		t.Fatalf("expected 200 and Flusher intact, got code=%d flushed=%v", w.Code, w.Flushed)
	}

	// OriginGuard: cookie mutation with foreign origin rejected, matching origin + JSON allowed, Bearer-only allowed.
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mutate", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "tok"})
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example.com")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign origin, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mutate", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "tok"})
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://app.example.com")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-JSON content-type, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mutate", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "tok"})
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Origin", "https://app.example.com")
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowed origin + JSON, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mutate", nil)
	req.Header.Set("Authorization", "Bearer "+browserFreshPair.AccessToken)
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for cookie-less Bearer request, got %d", w.Code)
	}
}

func TestOAuth2_MissingNonceFailsClosedAndSessionManagerWiring(t *testing.T) {
	nonce := "expected-nonce"
	srv := oidcServer(t, "idp-sub", &nonce)
	user := &mockUser{id: uuid.New(), roles: []string{"user"}}
	prov := &idTokenProvider{mockOAuth2Provider: mockOAuth2Provider{user: user}}
	a := NewOAuth2BearerAuthenticator(OAuth2Config{
		Provider:             prov,
		Endpoint:             oauth2.Endpoint{AuthURL: srv.URL, TokenURL: srv.URL + "/token"},
		ClientID:             "cid",
		Secret:               "unused-legacy-secret",
		LoginSuccessRedirect: "https://app.example/done",
	})
	a.EnableOIDCValidation(srv.URL)

	// Missing nonce in StateStore must fail closed instead of skipping nonce check.
	ctx := context.Background()
	_ = a.stateStore.Set(ctx, "s:st-no-nonce", "1", time.Minute)
	_ = a.stateStore.Set(ctx, "p:st-no-nonce", "v", time.Minute)
	c := callbackRequest("st-no-nonce", nil)
	a.callback(c)
	if loc := c.Writer.Header().Get("Location"); !strings.Contains(loc, "error=missing_nonce") {
		t.Fatalf("expected missing_nonce redirect, got %q", loc)
	}

	// Wiring SessionManager with Store and Allowlist mints allowed JTIs, resolves the app's model.User via provider, and populates Principal.
	allowlist := &testTokenAllowlist{allowed: map[string]bool{}}
	store := newTestSessionStore(0)
	store.sessions["sess-42"] = &memSession{rec: SessionRecord{SessionID: "sess-42", Subject: user.id.String()}}
	sm, err := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		Issuer:       "Custom OIDC App",
		Audience:     "custom-aud",
		Store:        store,
		Allowlist:    allowlist,
	})
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	a.SetSessionManager(sm)
	a.OnLogin(func(_ *gin.Context, _ model.User) (map[string]any, error) {
		return map[string]any{"sid": "sess-42"}, nil
	})
	_ = a.stateStore.Set(ctx, "s:st-ok", "1", time.Minute)
	_ = a.stateStore.Set(ctx, "p:st-ok", "v", time.Minute)
	_ = a.stateStore.Set(ctx, "n:st-ok", nonce, time.Minute)

	c2 := callbackRequest("st-ok", nil)
	a.callback(c2)
	tok := parseQueryParam(t, c2.Writer.Header().Get("Location"), "token")
	if tok == "" {
		t.Fatalf("expected token in redirect, got %q", c2.Writer.Header().Get("Location"))
	}

	authCtx := bearerContext(tok)
	gotUser, err := a.Authenticate(authCtx)
	if err != nil || gotUser == nil || gotUser.ID() != user.id {
		t.Fatalf("Authenticate via SessionManager failed: user=%v err=%v", gotUser, err)
	}
	if _, isAppUser := gotUser.(*mockUser); !isAppUser {
		t.Fatalf("expected concrete *mockUser from provider, got %T", gotUser)
	}
	p, ok := PrincipalFromContext(authCtx)
	if !ok || p.SessionID != "sess-42" || p.Subject != user.id.String() {
		t.Fatalf("expected Principal in context with sid=sess-42, got %+v", p)
	}

	// Rejected provider user must clear Principal so ChainAuthenticator and guards do not accept it.
	prov.user = nil
	revokedCtx := bearerContext(tok)
	if u, err := NewChain(a).Authenticate(revokedCtx); err != nil || u != nil {
		t.Fatalf("expected nil user when provider rejects, got u=%v err=%v", u, err)
	}
	if _, ok := PrincipalFromContext(revokedCtx); ok {
		t.Fatal("expected Principal cleared when provider rejects user")
	}
}

type testTokenAllowlist struct {
	mu      sync.Mutex
	allowed map[string]bool
}

func (a *testTokenAllowlist) Allow(_ context.Context, jti, _ string, _ time.Duration) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.allowed[jti] = true
	return nil
}

func (a *testTokenAllowlist) IsAllowed(_ context.Context, jti string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allowed[jti], nil
}

func (a *testTokenAllowlist) Revoke(_ context.Context, jti string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.allowed, jti)
	return nil
}

func TestMemoryStateStore_LazyExpiryAndBoundedSize(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStateStore()
	store.now = func() time.Time { return now }
	store.maxSize = 3

	ctx := context.Background()
	_ = store.Set(ctx, "k1", "v1", 5*time.Second)
	_ = store.Set(ctx, "k2", "v2", 10*time.Second)
	_ = store.Set(ctx, "k3", "v3", 15*time.Second)
	_ = store.Set(ctx, "k4", "v4", 20*time.Second)

	// Oldest expiry (k1) evicted when exceeding maxSize.
	if val, _ := store.Pop(ctx, "k1"); val != "" {
		t.Fatalf("expected k1 evicted, got %q", val)
	}

	// Advance clock past k2's TTL; lazy expiry returns empty string.
	now = now.Add(11 * time.Second)
	if val, _ := store.Pop(ctx, "k2"); val != "" {
		t.Fatalf("expected expired k2 to return empty, got %q", val)
	}
	if val, _ := store.Pop(ctx, "k3"); val != "v3" {
		t.Fatalf("expected live k3=v3, got %q", val)
	}
}

func TestSessionManager_SigningAlgAndDualAlgTransition(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	for _, bad := range []SessionConfig{
		{AccessSecret: testAccessSecret, SigningAlg: "none"},
		{AccessSecret: testAccessSecret, SigningAlg: "RS256"},
		{AccessSecret: testAccessSecret, SigningAlg: AlgHS512, VerifySigningAlgs: []string{"none"}},
		{AccessSecret: testAccessSecret, SigningAlg: AlgHS512, VerifySigningAlgs: []string{""}},
		{AccessSecret: testAccessSecret, SigningAlg: AlgHS512, VerifySigningAlgs: []string{"RS256"}},
	} {
		if _, err := NewSessionManager(bad); err == nil {
			t.Fatalf("expected NewSessionManager to reject %+v", bad)
		}
	}

	smStrict, err := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		SigningAlg:   AlgHS512,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSessionManager HS512: %v", err)
	}
	pair512, err := smStrict.Issue(context.Background(), IssueParams{Subject: "u-512"})
	if err != nil {
		t.Fatalf("Issue HS512: %v", err)
	}
	parsedUnverified, _, err := jwt.NewParser().ParseUnverified(pair512.AccessToken, jwt.MapClaims{})
	if err != nil || parsedUnverified.Method.Alg() != AlgHS512 {
		t.Fatalf("expected HS512 header alg, got %v err=%v", parsedUnverified.Method, err)
	}
	if p, err := smStrict.ParseAccessToken(pair512.AccessToken); err != nil || p.Subject != "u-512" {
		t.Fatalf("expected HS512 token to verify, got p=%+v err=%v", p, err)
	}

	smLegacy, err := NewSessionManager(SessionConfig{
		AccessSecret: testAccessSecret,
		Now:          func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSessionManager default: %v", err)
	}
	pair256, err := smLegacy.Issue(context.Background(), IssueParams{Subject: "u-256"})
	if err != nil {
		t.Fatalf("Issue HS256: %v", err)
	}
	noneTok, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"iss": sessionJWTIssuer,
		"aud": sessionJWTAudience,
		"sub": "u-none",
		"exp": now.Add(time.Hour).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("sign none: %v", err)
	}
	if _, err := smStrict.ParseAccessToken(pair256.AccessToken); err == nil {
		t.Fatal("expected HS512-only SessionManager to reject HS256 token")
	}
	if _, err := smStrict.ParseAccessToken(noneTok); err == nil {
		t.Fatal("expected HS512-only SessionManager to reject alg=none token")
	}

	// Dual-alg transition: sign with HS512 while accepting both HS512 and legacy HS256.
	smTransition, err := NewSessionManager(SessionConfig{
		AccessSecret:      testAccessSecret,
		SigningAlg:        AlgHS512,
		VerifySigningAlgs: []string{AlgHS512, AlgHS256},
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSessionManager transition: %v", err)
	}
	if p, err := smTransition.ParseAccessToken(pair512.AccessToken); err != nil || p.Subject != "u-512" {
		t.Fatalf("expected transition manager to verify HS512, got p=%+v err=%v", p, err)
	}
	if p, err := smTransition.ParseAccessToken(pair256.AccessToken); err != nil || p.Subject != "u-256" {
		t.Fatalf("expected transition manager to verify legacy HS256, got p=%+v err=%v", p, err)
	}
	hs384Tok, _ := jwt.NewWithClaims(jwt.SigningMethodHS384, jwt.MapClaims{
		"iss": sessionJWTIssuer,
		"aud": sessionJWTAudience,
		"sub": "u-384",
		"exp": now.Add(time.Hour).Unix(),
	}).SignedString(testAccessSecret)
	if _, err := smTransition.ParseAccessToken(hs384Tok); err == nil {
		t.Fatal("expected transition manager to reject unpermitted HS384 token")
	}
	if _, err := smTransition.ParseAccessToken(noneTok); err == nil {
		t.Fatal("expected transition manager to reject alg=none token")
	}

	// Standalone BearerAuthenticator and OAuth2BearerAuthenticator support SetSigningAlg and fail closed on invalid algs.
	u := &mockUser{id: uuid.New()}
	bearer := NewBearerAuthenticator(newMockUserProvider(), string(testAccessSecret)).SetSigningAlg(AlgHS512, AlgHS256)
	bTok, err := bearer.createToken(u)
	if err != nil {
		t.Fatalf("bearer createToken HS512: %v", err)
	}
	if got := bearer.extractToken(bTok); got == nil || *got != u.id {
		t.Fatalf("bearer extractToken HS512 failed: %v", got)
	}
	legacyBearerTok, _ := NewBearerAuthenticator(newMockUserProvider(), string(testAccessSecret)).createToken(u)
	if got := bearer.extractToken(legacyBearerTok); got == nil || *got != u.id {
		t.Fatalf("bearer transition extractToken HS256 failed: %v", got)
	}
	bearerBad := NewBearerAuthenticator(newMockUserProvider(), string(testAccessSecret)).SetSigningAlg("none")
	if _, err := bearerBad.createToken(u); err == nil {
		t.Fatal("expected BearerAuthenticator with invalid alg to fail closed on createToken")
	}
	if got := bearerBad.extractToken(legacyBearerTok); got != nil {
		t.Fatal("expected BearerAuthenticator with invalid alg to fail closed on extractToken")
	}

	oauth := NewOAuth2BearerAuthenticator(OAuth2Config{
		Provider: &mockOAuth2Provider{user: u},
		Secret:   string(testAccessSecret),
	}).SetSigningAlg(AlgHS512, AlgHS256)
	oTok, err := oauth.createToken(context.Background(), u, nil)
	if err != nil {
		t.Fatalf("oauth createToken HS512: %v", err)
	}
	if got, _ := oauth.extractToken(oTok); got == nil || *got != u.id {
		t.Fatalf("oauth extractToken HS512 failed: %v", got)
	}
	oauthBad := NewOAuth2BearerAuthenticator(OAuth2Config{
		Provider: &mockOAuth2Provider{user: u},
		Secret:   string(testAccessSecret),
	}).SetSigningAlg("RS256")
	if _, err := oauthBad.createToken(context.Background(), u, nil); err == nil {
		t.Fatal("expected OAuth2BearerAuthenticator with invalid alg to fail closed on createToken")
	}
	if got, _ := oauthBad.extractToken(legacyBearerTok); got != nil {
		t.Fatal("expected OAuth2BearerAuthenticator with invalid alg to fail closed on extractToken")
	}
}
