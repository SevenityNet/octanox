package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/model"
)

type RotateMatch int

const (
	MatchInvalid RotateMatch = iota
	MatchCurrent
	MatchGrace
	MatchGraceRejected
	MatchReused
	MatchExpired
	MatchTypeDisallowed
)

type SessionRecord struct {
	SessionID    string
	Subject      string
	SessionType  string
	AuthTime     time.Time
	AMR          []string
	Impersonator string
	Roles        []string
	JTI          string
	IssuedAt     time.Time
	ExpiresAt    time.Time
	ClientIP     string
	UserAgent    string
	Claims       map[string]any
	Extra        any
}

type RotateResult struct {
	Match   RotateMatch
	Session SessionRecord
}

// TokenAllowlist tracks active access-token JTIs; implementations without SessionTokenAllowlist rely on SessionStore.ValidateSession for per-session revocation.
type TokenAllowlist interface {
	Allow(ctx context.Context, jti, subject string, ttl time.Duration) error
	IsAllowed(ctx context.Context, jti string) (bool, error)
	Revoke(ctx context.Context, jti string) error
}

type SessionTokenAllowlist interface {
	TokenAllowlist
	AllowForSession(ctx context.Context, jti, subject, sessionID string, ttl time.Duration) error
	RevokeSession(ctx context.Context, sessionID string) error
	RevokeAllForSubject(ctx context.Context, subject string) error
}

type SessionStore interface {
	CreateSession(ctx context.Context, rec SessionRecord, rawRefreshToken string) (string, error)
	RotateSession(ctx context.Context, rawRefreshToken string, now time.Time, newRawRefreshToken string, nextTTL time.Duration) (*RotateResult, error)
	ValidateSession(ctx context.Context, principal *Principal, iat time.Time) (*Principal, error)
	RevokeSession(ctx context.Context, sessionID string) error
	RevokeAllSessions(ctx context.Context, subject string) error
	UpdateAuthTime(ctx context.Context, sessionID string, authTime time.Time, amr []string) error
}

type TypedSessionStore interface {
	RotateSessionForTypes(ctx context.Context, rawRefreshToken string, now time.Time, newRawRefreshToken string, nextTTL time.Duration, allowedTypes []string) (*RotateResult, error)
}

const (
	AlgHS256 = "HS256"
	AlgHS384 = "HS384"
	AlgHS512 = "HS512"
)

func resolveHMACMethod(alg string) (jwt.SigningMethod, error) {
	switch alg {
	case "", AlgHS256:
		return jwt.SigningMethodHS256, nil
	case AlgHS384:
		return jwt.SigningMethodHS384, nil
	case AlgHS512:
		return jwt.SigningMethodHS512, nil
	default:
		return nil, fmt.Errorf("auth: unsupported symmetric JWT signing algorithm %q", alg)
	}
}

func resolveHMACVerifyAlgs(signAlg string, verifyAlgs []string) ([]string, error) {
	signMethod, err := resolveHMACMethod(signAlg)
	if err != nil {
		return nil, err
	}
	out := []string{signMethod.Alg()}
	for _, alg := range verifyAlgs {
		if alg == "" {
			return nil, errors.New("auth: empty algorithm in verify signing algorithms")
		}
		m, err := resolveHMACMethod(alg)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, m.Alg()) {
			out = append(out, m.Alg())
		}
	}
	return out, nil
}

type SessionConfig struct {
	AccessSecret       []byte
	SigningAlg         string
	VerifySigningAlgs  []string
	Issuer             string
	Audience           string
	AccessTTL          time.Duration
	RefreshTTL         time.Duration
	DefaultSessionType string
	CookieName         string
	CookieDomain       string
	CookiePath         string
	CookieSecure       bool
	CookieSameSite     http.SameSite
	Store              SessionStore
	Allowlist          TokenAllowlist
	Now                func() time.Time
	Audit              AuditSink
}

type IssueParams struct {
	Subject      string
	SessionType  string
	AuthTime     time.Time
	AMR          []string
	Impersonator string
	Roles        []string
	AccessTTL    time.Duration
	RefreshTTL   time.Duration
	ClientIP     string
	UserAgent    string
	Claims       map[string]any
	Extra        any
}

type TokenPair struct {
	AccessToken      string
	RefreshToken     string
	SessionID        string
	JTI              string
	SessionType      string
	AccessExpiresAt  time.Time
	RefreshExpiresAt time.Time
	AuthTime         time.Time
	AMR              []string
}

type SessionManager struct {
	cfg           SessionConfig
	signingMethod jwt.SigningMethod
	verifyAlgs    []string
}

func NewSessionManager(cfg SessionConfig) (*SessionManager, error) {
	if len(cfg.AccessSecret) < 32 {
		return nil, fmt.Errorf("auth: access secret must be at least 32 bytes, got %d", len(cfg.AccessSecret))
	}
	signingMethod, err := resolveHMACMethod(cfg.SigningAlg)
	if err != nil {
		return nil, err
	}
	verifyAlgs, err := resolveHMACVerifyAlgs(cfg.SigningAlg, cfg.VerifySigningAlgs)
	if err != nil {
		return nil, err
	}
	secret := make([]byte, len(cfg.AccessSecret))
	copy(secret, cfg.AccessSecret)
	cfg.AccessSecret = secret
	cfg.SigningAlg = signingMethod.Alg()
	cfg.VerifySigningAlgs = slices.Clone(verifyAlgs)

	if cfg.Issuer == "" {
		cfg.Issuer = sessionJWTIssuer
	}
	if cfg.Audience == "" {
		cfg.Audience = sessionJWTAudience
	}
	if cfg.AccessTTL <= 0 {
		cfg.AccessTTL = time.Hour
	}
	if cfg.RefreshTTL <= 0 {
		cfg.RefreshTTL = 7 * 24 * time.Hour
	}
	if cfg.DefaultSessionType == "" {
		cfg.DefaultSessionType = "browser"
	}
	if cfg.CookiePath == "" {
		cfg.CookiePath = "/"
	}
	if cfg.CookieSameSite == 0 {
		cfg.CookieSameSite = http.SameSiteLaxMode
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &SessionManager{
		cfg:           cfg,
		signingMethod: signingMethod,
		verifyAlgs:    verifyAlgs,
	}, nil
}

func GenerateOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("auth: opaque token generation failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func DefaultTokenHash(raw string) (string, error) {
	sum := sha512.Sum512([]byte(raw))
	return hex.EncodeToString(sum[:]), nil
}

// HexTokenHash hashes hex-decoded token bytes to match mtnai-backend's live refresh_tokens table.
func HexTokenHash(raw string) (string, error) {
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return "", err
	}
	sum := sha512.Sum512(decoded)
	return hex.EncodeToString(sum[:]), nil
}

func (sm *SessionManager) now() time.Time {
	return sm.cfg.Now().UTC()
}

func (sm *SessionManager) HasStore() bool {
	return sm != nil && sm.cfg.Store != nil
}

func (sm *SessionManager) Method() AuthenticationMethod {
	return AuthenticationMethodBearer
}

func (sm *SessionManager) Issue(ctx context.Context, params IssueParams) (*TokenPair, error) {
	if params.Subject == "" {
		return nil, errors.New("auth: subject is required")
	}
	now := sm.now()
	sessionType := params.SessionType
	if sessionType == "" {
		sessionType = sm.cfg.DefaultSessionType
	}
	accessTTL := params.AccessTTL
	if accessTTL <= 0 {
		accessTTL = sm.cfg.AccessTTL
	}
	refreshTTL := params.RefreshTTL
	if refreshTTL <= 0 {
		refreshTTL = sm.cfg.RefreshTTL
	}
	if accessTTL > refreshTTL {
		accessTTL = refreshTTL
	}
	authTime := params.AuthTime
	if authTime.IsZero() {
		authTime = now
	}
	rawRefresh, err := GenerateOpaqueToken()
	if err != nil {
		return nil, err
	}
	jti := uuid.New().String()
	rec := SessionRecord{
		Subject:      params.Subject,
		SessionType:  sessionType,
		AuthTime:     authTime,
		AMR:          slices.Clone(params.AMR),
		Impersonator: params.Impersonator,
		Roles:        slices.Clone(params.Roles),
		JTI:          jti,
		IssuedAt:     now,
		ExpiresAt:    now.Add(refreshTTL),
		ClientIP:     params.ClientIP,
		UserAgent:    params.UserAgent,
		Claims:       maps.Clone(params.Claims),
		Extra:        params.Extra,
	}
	sessionID := uuid.New().String()
	if sm.cfg.Store != nil {
		sid, err := sm.cfg.Store.CreateSession(ctx, rec, rawRefresh)
		if err != nil {
			return nil, err
		}
		if sid != "" {
			sessionID = sid
		}
	}
	if err := sm.allowToken(ctx, jti, params.Subject, sessionID, accessTTL); err != nil {
		return nil, err
	}
	accessTok, err := sm.mintAccessToken(now, accessTTL, sessionID, jti, params.Subject, sessionType, authTime, rec.AMR, params.Impersonator, rec.Roles, params.Claims)
	if err != nil {
		return nil, err
	}
	return &TokenPair{
		AccessToken:      accessTok,
		RefreshToken:     rawRefresh,
		SessionID:        sessionID,
		JTI:              jti,
		SessionType:      sessionType,
		AccessExpiresAt:  now.Add(accessTTL),
		RefreshExpiresAt: rec.ExpiresAt,
		AuthTime:         authTime,
		AMR:              rec.AMR,
	}, nil
}

func (sm *SessionManager) Refresh(ctx context.Context, rawRefreshToken string, nextTTL time.Duration, clientIP string, allowedSessionTypes ...string) (*TokenPair, error) {
	if sm.cfg.Store == nil {
		return nil, errors.New("auth: session store is not configured")
	}
	var typedStore TypedSessionStore
	if len(allowedSessionTypes) > 0 {
		var ok bool
		typedStore, ok = sm.cfg.Store.(TypedSessionStore)
		if !ok {
			return nil, errors.New("auth: session store does not implement TypedSessionStore")
		}
	}
	if rawRefreshToken == "" {
		return nil, ErrUnauthorized
	}
	if nextTTL <= 0 {
		nextTTL = sm.cfg.RefreshTTL
	}
	now := sm.now()
	newRawRefresh, err := GenerateOpaqueToken()
	if err != nil {
		return nil, err
	}
	var res *RotateResult
	if typedStore != nil {
		res, err = typedStore.RotateSessionForTypes(ctx, rawRefreshToken, now, newRawRefresh, nextTTL, allowedSessionTypes)
	} else {
		res, err = sm.cfg.Store.RotateSession(ctx, rawRefreshToken, now, newRawRefresh, nextTTL)
	}
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, ErrUnauthorized
	}
	switch res.Match {
	case MatchReused:
		reason := "refresh_token_reused"
		if res.Session.Subject != "" {
			if revokeErr := sm.cfg.Store.RevokeAllSessions(ctx, res.Session.Subject); revokeErr != nil {
				reason = "refresh_token_reused; revoke_all_failed: " + revokeErr.Error()
			}
			if sa, ok := sm.cfg.Allowlist.(SessionTokenAllowlist); ok {
				if allowErr := sa.RevokeAllForSubject(ctx, res.Session.Subject); allowErr != nil {
					reason += "; allowlist_revoke_all_failed: " + allowErr.Error()
				}
			}
		}
		EmitAudit(ctx, sm.cfg.Audit, AuditEvent{
			Type:        AuditRefreshReuse,
			Timestamp:   now,
			Subject:     res.Session.Subject,
			SessionID:   res.Session.SessionID,
			SessionType: res.Session.SessionType,
			IP:          clientIP,
			Reason:      reason,
		})
		return nil, ErrRefreshReused
	case MatchGraceRejected:
		return nil, ErrRefreshReused
	case MatchTypeDisallowed:
		return nil, ErrSessionTypeDisallowed
	case MatchGrace, MatchCurrent:
	default:
		return nil, ErrUnauthorized
	}

	sessionType := res.Session.SessionType
	if sessionType == "" {
		sessionType = sm.cfg.DefaultSessionType
	}
	if len(allowedSessionTypes) > 0 && !slices.Contains(allowedSessionTypes, sessionType) {
		return nil, ErrSessionTypeDisallowed
	}
	refreshExp := res.Session.ExpiresAt
	if refreshExp.IsZero() {
		refreshExp = now.Add(nextTTL)
	}
	rem := refreshExp.Sub(now)
	if rem <= 0 {
		return nil, ErrUnauthorized
	}
	accessTTL := min(sm.cfg.AccessTTL, rem)
	jti := uuid.New().String()
	if err := sm.allowToken(ctx, jti, res.Session.Subject, res.Session.SessionID, accessTTL); err != nil {
		return nil, err
	}
	// Preserve AuthTime verbatim on refresh so token rotation never extends step-up freshness.
	accessTok, err := sm.mintAccessToken(now, accessTTL, res.Session.SessionID, jti, res.Session.Subject, sessionType, res.Session.AuthTime, res.Session.AMR, res.Session.Impersonator, res.Session.Roles, res.Session.Claims)
	if err != nil {
		return nil, err
	}
	return &TokenPair{
		AccessToken:      accessTok,
		RefreshToken:     newRawRefresh,
		SessionID:        res.Session.SessionID,
		JTI:              jti,
		SessionType:      sessionType,
		AccessExpiresAt:  now.Add(accessTTL),
		RefreshExpiresAt: refreshExp,
		AuthTime:         res.Session.AuthTime,
		AMR:              slices.Clone(res.Session.AMR),
	}, nil
}

func (sm *SessionManager) Reauth(ctx context.Context, principal *Principal, amr []string, clientIP string) (*TokenPair, error) {
	if principal == nil || principal.Subject == "" {
		return nil, ErrUnauthorized
	}
	now := sm.now()
	if sm.cfg.Store != nil && principal.SessionID != "" {
		if err := sm.cfg.Store.UpdateAuthTime(ctx, principal.SessionID, now, amr); err != nil {
			return nil, err
		}
	}
	sessionType := principal.SessionType
	if sessionType == "" {
		sessionType = sm.cfg.DefaultSessionType
	}
	jti := uuid.New().String()
	if err := sm.allowToken(ctx, jti, principal.Subject, principal.SessionID, sm.cfg.AccessTTL); err != nil {
		return nil, err
	}
	accessTok, err := sm.mintAccessToken(now, sm.cfg.AccessTTL, principal.SessionID, jti, principal.Subject, sessionType, now, amr, principal.Impersonator, principal.Roles, principal.Claims)
	if err != nil {
		return nil, err
	}
	EmitAudit(ctx, sm.cfg.Audit, AuditEvent{
		Type:        AuditReauthSuccess,
		Timestamp:   now,
		Subject:     principal.Subject,
		SessionID:   principal.SessionID,
		SessionType: sessionType,
		IP:          clientIP,
	})
	return &TokenPair{
		AccessToken:     accessTok,
		SessionID:       principal.SessionID,
		JTI:             jti,
		SessionType:     sessionType,
		AccessExpiresAt: now.Add(sm.cfg.AccessTTL),
		AuthTime:        now,
		AMR:             slices.Clone(amr),
	}, nil
}

func (sm *SessionManager) allowToken(ctx context.Context, jti, subject, sessionID string, ttl time.Duration) error {
	if sm.cfg.Allowlist == nil {
		return nil
	}
	if sa, ok := sm.cfg.Allowlist.(SessionTokenAllowlist); ok {
		return sa.AllowForSession(ctx, jti, subject, sessionID, ttl)
	}
	return sm.cfg.Allowlist.Allow(ctx, jti, subject, ttl)
}

func (sm *SessionManager) RevokeSession(ctx context.Context, sessionID, subject, clientIP string) error {
	sa, hasSessionAllowlist := sm.cfg.Allowlist.(SessionTokenAllowlist)
	if sm.cfg.Store == nil && !hasSessionAllowlist {
		return nil
	}
	var storeErr, allowErr error
	if sm.cfg.Store != nil {
		storeErr = sm.cfg.Store.RevokeSession(ctx, sessionID)
	}
	if hasSessionAllowlist && sessionID != "" {
		allowErr = sa.RevokeSession(ctx, sessionID)
	}
	if storeErr != nil && allowErr != nil {
		return errors.Join(storeErr, allowErr)
	}
	if storeErr != nil {
		return storeErr
	}
	if allowErr != nil {
		return allowErr
	}
	EmitAudit(ctx, sm.cfg.Audit, AuditEvent{
		Type:      AuditSessionRevoked,
		Timestamp: sm.now(),
		Subject:   subject,
		SessionID: sessionID,
		IP:        clientIP,
	})
	return nil
}

func (sm *SessionManager) RevokeAllSessions(ctx context.Context, subject, clientIP string) error {
	sa, hasSessionAllowlist := sm.cfg.Allowlist.(SessionTokenAllowlist)
	if sm.cfg.Store == nil && !hasSessionAllowlist {
		return nil
	}
	var storeErr, allowErr error
	if sm.cfg.Store != nil {
		storeErr = sm.cfg.Store.RevokeAllSessions(ctx, subject)
	}
	if hasSessionAllowlist && subject != "" {
		allowErr = sa.RevokeAllForSubject(ctx, subject)
	}
	if storeErr != nil && allowErr != nil {
		return errors.Join(storeErr, allowErr)
	}
	if storeErr != nil {
		return storeErr
	}
	if allowErr != nil {
		return allowErr
	}
	EmitAudit(ctx, sm.cfg.Audit, AuditEvent{
		Type:      AuditSessionsRevokedAll,
		Timestamp: sm.now(),
		Subject:   subject,
		IP:        clientIP,
	})
	return nil
}

func (sm *SessionManager) mintAccessToken(now time.Time, ttl time.Duration, sessionID, jti, subject, sessionType string, authTime time.Time, amr []string, impersonator string, roles []string, extraClaims map[string]any) (string, error) {
	claims := jwt.MapClaims{}
	// Copy custom claims first so reserved registered and security claims below always win.
	for k, v := range extraClaims {
		claims[k] = v
	}
	claims["iss"] = sm.cfg.Issuer
	claims["aud"] = sm.cfg.Audience
	claims["sub"] = subject
	if sessionID != "" {
		claims["sid"] = sessionID
	}
	claims["jti"] = jti
	claims["iat"] = now.Unix()
	claims["nbf"] = now.Unix()
	claims["exp"] = now.Add(ttl).Unix()
	if sessionType != "" {
		claims["st"] = sessionType
	}
	if !authTime.IsZero() {
		claims["auth_time"] = authTime.Unix()
	} else {
		delete(claims, "auth_time")
	}
	if len(amr) > 0 {
		claims["amr"] = slices.Clone(amr)
	} else {
		delete(claims, "amr")
	}
	if impersonator != "" {
		claims["imp"] = impersonator
	} else {
		delete(claims, "imp")
	}
	if len(roles) > 0 {
		claims["roles"] = slices.Clone(roles)
	}
	tok := jwt.NewWithClaims(sm.signingMethod, claims)
	return tok.SignedString(sm.cfg.AccessSecret)
}

func (sm *SessionManager) ParseAccessToken(tokenStr string) (*Principal, error) {
	if tokenStr == "" {
		return nil, ErrUnauthorized
	}
	token, err := jwt.Parse(tokenStr, func(_ *jwt.Token) (any, error) {
		return sm.cfg.AccessSecret, nil
	},
		jwt.WithValidMethods(sm.verifyAlgs),
		jwt.WithIssuer(sm.cfg.Issuer),
		jwt.WithAudience(sm.cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(sm.now),
	)
	if err != nil || !token.Valid {
		return nil, ErrUnauthorized
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, ErrUnauthorized
	}
	sub, ok := claims["sub"].(string)
	if !ok || sub == "" {
		return nil, ErrUnauthorized
	}
	sessionID, _ := claims["sid"].(string)
	sessionType, _ := claims["st"].(string)
	if sessionType == "" {
		sessionType = sm.cfg.DefaultSessionType
	}
	impersonator, _ := claims["imp"].(string)
	var authTime time.Time
	if v, ok := claimInt64(claims["auth_time"]); ok && v > 0 {
		authTime = time.Unix(v, 0).UTC()
	}
	p := &Principal{
		Subject:      sub,
		SessionID:    sessionID,
		SessionType:  sessionType,
		AuthTime:     authTime,
		AMR:          claimStringSlice(claims["amr"]),
		Impersonator: impersonator,
		Roles:        claimStringSlice(claims["roles"]),
		Claims:       map[string]any(claims),
	}
	return p, nil
}

func extractBearerToken(c *gin.Context) string {
	header := c.GetHeader("Authorization")
	if len(header) > 7 && strings.HasPrefix(header, "Bearer ") {
		return header[7:]
	}
	return ""
}

func appendUniqueToken(tokens []string, tok string) []string {
	if tok == "" || slices.Contains(tokens, tok) {
		return tokens
	}
	return append(tokens, tok)
}

func (sm *SessionManager) extractCandidateTokens(c *gin.Context) []string {
	var tokens []string
	tokens = appendUniqueToken(tokens, extractBearerToken(c))
	if sm.cfg.CookieName != "" {
		if cookie, err := c.Cookie(sm.cfg.CookieName); err == nil {
			tokens = appendUniqueToken(tokens, cookie)
		}
	}
	return tokens
}

func (sm *SessionManager) SetAccessCookie(c *gin.Context, token string, maxAge int) {
	if sm.cfg.CookieName == "" {
		return
	}
	c.SetSameSite(sm.cfg.CookieSameSite)
	c.SetCookie(sm.cfg.CookieName, token, maxAge, sm.cfg.CookiePath, sm.cfg.CookieDomain, sm.cfg.CookieSecure, true)
}

func (sm *SessionManager) ClearAccessCookie(c *gin.Context) {
	sm.SetAccessCookie(c, "", -1)
}

func (sm *SessionManager) Authenticate(c *gin.Context) (model.User, error) {
	for _, tok := range sm.extractCandidateTokens(c) {
		u, err := sm.authenticateToken(c, tok)
		if err != nil {
			WithPrincipal(c, nil)
			return nil, err
		}
		if u != nil {
			return u, nil
		}
		WithPrincipal(c, nil)
	}
	return nil, nil
}

func (sm *SessionManager) authenticateToken(c *gin.Context, tokenStr string) (model.User, error) {
	if tokenStr == "" {
		return nil, nil
	}
	principal, err := sm.ParseAccessToken(tokenStr)
	if err != nil {
		return nil, nil
	}
	if sm.cfg.Allowlist != nil {
		jti, _ := principal.Claims["jti"].(string)
		if jti == "" {
			return nil, nil
		}
		allowed, err := sm.cfg.Allowlist.IsAllowed(c.Request.Context(), jti)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, nil
		}
	}
	var iat time.Time
	if v, ok := claimInt64(principal.Claims["iat"]); ok && v > 0 {
		iat = time.Unix(v, 0).UTC()
	}
	if sm.cfg.Store != nil {
		validated, err := sm.cfg.Store.ValidateSession(c.Request.Context(), principal, iat)
		if err != nil {
			return nil, err
		}
		if validated == nil {
			return nil, nil
		}
		principal = validated
	}
	WithPrincipal(c, principal)
	if u, ok := principal.Extra.(model.User); ok && u != nil {
		return u, nil
	}
	return NewPrincipalUser(principal), nil
}

type ChainAuthenticator struct {
	authenticators []Authenticator
}

func NewChain(authenticators ...Authenticator) *ChainAuthenticator {
	filtered := make([]Authenticator, 0, len(authenticators))
	for _, a := range authenticators {
		if a != nil {
			filtered = append(filtered, a)
		}
	}
	return &ChainAuthenticator{authenticators: filtered}
}

func (ch *ChainAuthenticator) Method() AuthenticationMethod {
	if len(ch.authenticators) > 0 {
		return ch.authenticators[0].Method()
	}
	return AuthenticationMethodBearer
}

func (ch *ChainAuthenticator) Authenticate(c *gin.Context) (model.User, error) {
	for _, a := range ch.authenticators {
		u, err := a.Authenticate(c)
		if err != nil {
			return nil, err
		}
		if u != nil {
			if _, ok := PrincipalFromContext(c); !ok {
				WithPrincipal(c, PrincipalFromModelUser(u))
			}
			return u, nil
		}
		if p, ok := PrincipalFromContext(c); ok && p != nil {
			return NewPrincipalUser(p), nil
		}
	}
	return nil, nil
}

// GinMiddleware runs the authenticator chain without wrapping c.Writer so SSE http.Flusher stays intact.
func (ch *ChainAuthenticator) GinMiddleware(errWriter ErrorWriter) gin.HandlerFunc {
	ew := resolveErrorWriter(errWriter)
	return func(c *gin.Context) {
		if _, err := ch.Authenticate(c); err != nil {
			ew(c, err)
			c.Abort()
			return
		}
		c.Next()
	}
}

func RequireAuth(ew ErrorWriter) gin.HandlerFunc {
	writer := resolveErrorWriter(ew)
	return func(c *gin.Context) {
		if _, ok := PrincipalFromContext(c); !ok {
			writer(c, ErrUnauthorized)
			c.Abort()
			return
		}
		c.Next()
	}
}

func RequireRoles(ew ErrorWriter, roles ...string) gin.HandlerFunc {
	writer := resolveErrorWriter(ew)
	return func(c *gin.Context) {
		p, ok := PrincipalFromContext(c)
		if !ok {
			writer(c, ErrUnauthorized)
			c.Abort()
			return
		}
		if len(roles) > 0 {
			matched := false
			for _, r := range roles {
				if p.HasRole(r) {
					matched = true
					break
				}
			}
			if !matched {
				writer(c, ErrForbidden)
				c.Abort()
				return
			}
		}
		c.Next()
	}
}

func RequireSessionTypes(ew ErrorWriter, types ...string) gin.HandlerFunc {
	writer := resolveErrorWriter(ew)
	return func(c *gin.Context) {
		p, ok := PrincipalFromContext(c)
		if !ok {
			writer(c, ErrUnauthorized)
			c.Abort()
			return
		}
		if !slices.Contains(types, p.SessionType) {
			writer(c, ErrSessionTypeDisallowed)
			c.Abort()
			return
		}
		c.Next()
	}
}

func RequireFresh(ew ErrorWriter, maxAge time.Duration) gin.HandlerFunc {
	return requireFreshWithClock(ew, maxAge, time.Now)
}

func requireFreshWithClock(ew ErrorWriter, maxAge time.Duration, nowFn func() time.Time) gin.HandlerFunc {
	writer := resolveErrorWriter(ew)
	return func(c *gin.Context) {
		p, ok := PrincipalFromContext(c)
		if !ok {
			writer(c, ErrUnauthorized)
			c.Abort()
			return
		}
		if maxAge <= 0 || p.AuthTime.IsZero() || nowFn().Sub(p.AuthTime) > maxAge {
			writer(c, ErrSessionNotFresh)
			c.Abort()
			return
		}
		c.Next()
	}
}

type OriginGuardOptions struct {
	CookieNames            []string
	RequireJSONContentType bool
	ExemptPaths            []string
	ExemptPrefixes         []string
	ErrorWriter            ErrorWriter
}

func OriginGuard(allowedOrigins []string, opts OriginGuardOptions) gin.HandlerFunc {
	ew := resolveErrorWriter(opts.ErrorWriter)
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		if norm := normalizeOrigin(raw); norm != "" {
			allowed[norm] = struct{}{}
		}
	}
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
			c.Next()
			return
		}
		path := c.Request.URL.Path
		if slices.Contains(opts.ExemptPaths, path) {
			c.Next()
			return
		}
		for _, prefix := range opts.ExemptPrefixes {
			if prefix != "" && strings.HasPrefix(path, prefix) {
				c.Next()
				return
			}
		}
		if !hasSessionCookie(c, opts.CookieNames) {
			c.Next()
			return
		}
		if opts.RequireJSONContentType {
			mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
			if err != nil || !strings.EqualFold(mediaType, "application/json") {
				ew(c, ErrForbidden.WithMessage("Content-Type must be application/json"))
				c.Abort()
				return
			}
		}
		candidate := c.GetHeader("Origin")
		if candidate == "" {
			candidate = c.GetHeader("Referer")
		}
		norm := normalizeOrigin(candidate)
		if norm == "" {
			ew(c, ErrForbidden.WithMessage("Missing Origin or Referer header"))
			c.Abort()
			return
		}
		if _, ok := allowed[norm]; !ok {
			ew(c, ErrForbidden.WithMessage("Origin not allowed"))
			c.Abort()
			return
		}
		c.Next()
	}
}

func hasSessionCookie(c *gin.Context, names []string) bool {
	if len(names) == 0 {
		return len(c.Request.Cookies()) > 0
	}
	for _, name := range names {
		if val, err := c.Cookie(name); err == nil && val != "" {
			return true
		}
	}
	return false
}

func normalizeOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func claimInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

func claimStringSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return slices.Clone(s)
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}
