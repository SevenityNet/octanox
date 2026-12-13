package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/model"
	"golang.org/x/oauth2"
)

// OAuth2BearerAuthenticator implements OAuth2 Bearer token authentication with PKCE.
type OAuth2BearerAuthenticator struct {
	provider             OAuth2UserProvider
	config               oauth2.Config
	loginSuccessRedirect string
	secret               []byte
	exp                  int64
	stateStore           OAuthStateStore
	// Optional OIDC ID token validation
	validateIDToken bool
	oidcIssuer      string
	oidcCache       *oidcCache
	allowedOIDCAlgs []string
	signingAlg      string
	verifyAlgs      []string
	// Cookie-based auth settings
	useCookies   bool
	cookieName   string
	cookieDomain string
	cookieSecure bool
	// Callback for when cookie auth is enabled (used by Instance)
	onCookieAuthEnabled func()
	// Optional callback invoked during logout (e.g., to clear additional cookies)
	onLogout func(*gin.Context)
	// Optional callback invoked after user resolution but before the JWT is signed.
	onLogin func(*gin.Context, model.User) (map[string]any, error)
	// Bounds outbound token-exchange/OIDC HTTP; 0 uses defaultOAuthHTTPTimeout.
	httpTimeout time.Duration
	// Optional base client whose transport is preserved; nil uses http.DefaultClient.
	httpClient *http.Client
	// Optional login-initiation cookie that binds the OAuth state to the browser that started the login.
	stateCookie    bool
	stateTTL       time.Duration
	basePath       string
	sessionManager *SessionManager
}

const (
	// stateCookieName is the login-initiation cookie set by /login and required by the callback when state binding is enabled.
	stateCookieName      = "octanox_oauth_state"
	defaultOAuthStateTTL = 5 * time.Minute
	maxOAuthStateTTL     = 30 * time.Minute
)

// OAuth2Config holds the configuration for creating an OAuth2BearerAuthenticator.
type OAuth2Config struct {
	Provider             OAuth2UserProvider
	Endpoint             oauth2.Endpoint
	Scopes               []string
	ClientID             string
	ClientSecret         string
	Domain               string // Domain of this application (no trailing slash)
	BasePath             string // Base path for auth routes
	LoginSuccessRedirect string
	Secret               string // JWT signing secret
}

// NewOAuth2BearerAuthenticator creates a new OAuth2BearerAuthenticator.
func NewOAuth2BearerAuthenticator(cfg OAuth2Config) *OAuth2BearerAuthenticator {
	return &OAuth2BearerAuthenticator{
		provider:             cfg.Provider,
		loginSuccessRedirect: cfg.LoginSuccessRedirect,
		config: oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     cfg.Endpoint,
			RedirectURL:  cfg.Domain + cfg.BasePath + "/oauth2/callback",
			Scopes:       cfg.Scopes,
		},
		secret:     []byte(cfg.Secret),
		stateStore: NewMemoryStateStore(),
		oidcCache:  newOIDCCache(),
		exp:        86400, // Default 1 day
	}
}

// SetOnCookieAuthEnabled sets a callback to be invoked when cookie auth is enabled.
func (a *OAuth2BearerAuthenticator) SetOnCookieAuthEnabled(callback func()) {
	a.onCookieAuthEnabled = callback
}

// SetExp sets the expiration time for the token in seconds.
func (a *OAuth2BearerAuthenticator) SetExp(exp int64) {
	a.exp = exp
}

// SetHTTPTimeout bounds outbound token-exchange and OIDC discovery/JWKS calls; a non-positive value keeps the 10s default.
func (a *OAuth2BearerAuthenticator) SetHTTPTimeout(d time.Duration) *OAuth2BearerAuthenticator {
	a.httpTimeout = d
	return a
}

// SetHTTPClient supplies a base client for outbound OAuth/OIDC calls; octanox preserves its transport/redirect/jar and only layers the timeout on top.
func (a *OAuth2BearerAuthenticator) SetHTTPClient(c *http.Client) *OAuth2BearerAuthenticator {
	a.httpClient = c
	return a
}

// SetStateTTL sets the lifetime of OAuth state, PKCE, nonce, and state cookie (default 5m, capped at 30m).
func (a *OAuth2BearerAuthenticator) SetStateTTL(d time.Duration) *OAuth2BearerAuthenticator {
	a.stateTTL = d
	return a
}

func (a *OAuth2BearerAuthenticator) effectiveStateTTL() time.Duration {
	if a.stateTTL <= 0 {
		return defaultOAuthStateTTL
	}
	if a.stateTTL > maxOAuthStateTTL {
		return maxOAuthStateTTL
	}
	return a.stateTTL
}

// SetSessionManager delegates JWT minting and validation to a shared SessionManager while keeping v1.3.0 behavior when unset.
func (a *OAuth2BearerAuthenticator) SetSessionManager(sm *SessionManager) *OAuth2BearerAuthenticator {
	a.sessionManager = sm
	return a
}

// Method returns the authentication method.
func (a *OAuth2BearerAuthenticator) Method() AuthenticationMethod {
	return AuthenticationMethodBearerOAuth2
}

// UsesCookies returns true if cookie-based authentication is enabled.
func (a *OAuth2BearerAuthenticator) UsesCookies() bool {
	return a.useCookies
}

// Authenticate extracts and validates the JWT token from Authorization header or cookies without letting a stale cookie shadow a valid Bearer token.
func (a *OAuth2BearerAuthenticator) Authenticate(c *gin.Context) (model.User, error) {
	var candidates []string
	candidates = appendUniqueToken(candidates, extractBearerToken(c))
	if a.useCookies && a.cookieName != "" {
		if cookie, err := c.Cookie(a.cookieName); err == nil {
			candidates = appendUniqueToken(candidates, cookie)
		}
	}
	if a.sessionManager != nil && a.sessionManager.cfg.CookieName != "" && a.sessionManager.cfg.CookieName != a.cookieName {
		if cookie, err := c.Cookie(a.sessionManager.cfg.CookieName); err == nil {
			candidates = appendUniqueToken(candidates, cookie)
		}
	}

	for _, tokenString := range candidates {
		u, err := a.authenticateCandidate(c, tokenString)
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

func (a *OAuth2BearerAuthenticator) authenticateCandidate(c *gin.Context, tokenString string) (model.User, error) {
	if a.sessionManager != nil {
		u, err := a.sessionManager.authenticateToken(c, tokenString)
		if err != nil || u == nil {
			return nil, err
		}
		principal, ok := PrincipalFromContext(c)
		if !ok {
			return u, nil
		}
		if existing, ok := principal.Extra.(model.User); ok && existing != nil {
			return existing, nil
		}
		userID, err := uuid.Parse(principal.Subject)
		if err != nil {
			return nil, nil
		}
		var user model.User
		if cp, ok := a.provider.(OAuth2ClaimsUserProvider); ok {
			user, err = cp.ProvideByIDWithClaims(userID, principal.Claims)
		} else {
			user, err = a.provider.ProvideByID(userID)
		}
		if err != nil || user == nil {
			return nil, err
		}
		principal.Extra = user
		WithPrincipal(c, principal)
		return user, nil
	}

	userID, claims := a.extractToken(tokenString)
	if userID == nil {
		return nil, nil
	}

	// Prefer the claims-aware provider so custom claims (e.g. session id) are validated in the same query.
	if cp, ok := a.provider.(OAuth2ClaimsUserProvider); ok {
		return cp.ProvideByIDWithClaims(*userID, claims)
	}

	user, err := a.provider.ProvideByID(*userID)
	if err != nil {
		return nil, err
	}

	return user, nil
}

// RegisterRoutes registers the OAuth2 endpoints on the given router group.
func (a *OAuth2BearerAuthenticator) RegisterRoutes(r *gin.RouterGroup) {
	a.basePath = strings.TrimRight(r.BasePath(), "/")
	r.GET("/login", a.login)
	r.GET("/oauth2/callback", a.callback)
	// Always register logout endpoint for cookie-based auth
	r.POST("/logout", a.logout)
}

func (a *OAuth2BearerAuthenticator) login(c *gin.Context) {
	state := uuid.New().String()
	ctx := c.Request.Context()
	stateTTL := a.effectiveStateTTL()
	if err := a.stateStore.Set(ctx, "s:"+state, "1", stateTTL); err != nil {
		a.redirectAuthError(c, "state_store_failed", "Failed to start OAuth login")
		return
	}
	verifier, challenge := GeneratePKCE()
	if err := a.stateStore.Set(ctx, "p:"+state, verifier, stateTTL); err != nil {
		_, _ = a.stateStore.Pop(ctx, "s:"+state)
		a.redirectAuthError(c, "state_store_failed", "Failed to start OAuth login")
		return
	}
	nonce := GenerateNonce()
	if err := a.stateStore.Set(ctx, "n:"+state, nonce, stateTTL); err != nil {
		_, _ = a.stateStore.Pop(ctx, "s:"+state)
		_, _ = a.stateStore.Pop(ctx, "p:"+state)
		a.redirectAuthError(c, "state_store_failed", "Failed to start OAuth login")
		return
	}

	authOpts := []oauth2.AuthCodeOption{
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("nonce", nonce),
		oauth2.SetAuthURLParam("scope", strings.Join(a.config.Scopes, " ")),
	}
	if c.Query("prompt") == "create" {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("prompt", "create"))
	}
	if hint := sanitizeLoginHint(c.Query("login_hint")); hint != "" {
		authOpts = append(authOpts, oauth2.SetAuthURLParam("login_hint", hint))
	}
	authURL := a.config.AuthCodeURL(state, authOpts...)

	if a.stateCookie {
		a.setStateCookie(c, state, int(stateTTL.Seconds()))
	}
	c.Redirect(302, authURL)
}

func sanitizeLoginHint(raw string) string {
	hint := strings.TrimSpace(raw)
	if hint == "" || len(hint) > 254 {
		return ""
	}
	for i := 0; i < len(hint); i++ {
		if hint[i] < 0x20 || hint[i] == 0x7f {
			return ""
		}
	}
	return hint
}

func isSafeOAuthErrorCode(code string) bool {
	if len(code) == 0 || len(code) > 64 {
		return false
	}
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_') {
			return false
		}
	}
	return true
}

// setStateCookie scopes the state cookie to the callback path; SameSite=Lax still sends it on the IdP's top-level redirect.
func (a *OAuth2BearerAuthenticator) setStateCookie(c *gin.Context, value string, maxAge int) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(stateCookieName, value, maxAge, a.basePath+"/oauth2/callback", "", strings.HasPrefix(a.config.RedirectURL, "https://"), true)
}

func (a *OAuth2BearerAuthenticator) redirectAuthError(c *gin.Context, code, description string) {
	c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape(code)+"&error_description="+url.QueryEscape(description))
}

func (a *OAuth2BearerAuthenticator) callback(c *gin.Context) {
	// Check for OAuth error (e.g., user denied access)
	if errParam := c.Query("error"); errParam != "" {
		// Clean up state if present (user may have denied after starting flow)
		if state := c.Query("state"); state != "" {
			ctx := c.Request.Context()
			a.stateStore.Pop(ctx, "s:"+state)
			a.stateStore.Pop(ctx, "p:"+state)
			a.stateStore.Pop(ctx, "n:"+state)
		}
		// Redirect to frontend with error (URL-encode parameters)
		errorDesc := c.Query("error_description")
		if errorDesc == "" {
			errorDesc = errParam
		}
		c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape(errParam)+"&error_description="+url.QueryEscape(errorDesc))
		return
	}

	state := c.Query("state")
	ctx := c.Request.Context()
	val, _ := a.stateStore.Pop(ctx, "s:"+state)
	if a.stateCookie {
		bound, _ := c.Cookie(stateCookieName)
		a.setStateCookie(c, "", -1)
		if state == "" || subtle.ConstantTimeCompare([]byte(bound), []byte(state)) != 1 {
			val = ""
		}
	}
	if val == "" {
		c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape("invalid_state")+"&error_description="+url.QueryEscape("Invalid or expired OAuth state"))
		return
	}

	code := c.Query("code")

	// Retrieve PKCE verifier for this state
	verifier, _ := a.stateStore.Pop(ctx, "p:"+state)
	if verifier == "" {
		c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape("missing_pkce")+"&error_description="+url.QueryEscape("Missing PKCE verifier"))
		return
	}
	// Retrieve expected nonce for this state; fail closed when OIDC ID-token validation is enabled.
	expectedNonce, _ := a.stateStore.Pop(ctx, "n:"+state)
	if a.validateIDToken && expectedNonce == "" {
		a.redirectAuthError(c, "missing_nonce", "Missing OIDC nonce")
		return
	}

	exchangeCtx, cancel := context.WithTimeout(c.Request.Context(), a.effectiveTimeout())
	defer cancel()
	exchangeCtx = context.WithValue(exchangeCtx, oauth2.HTTPClient, boundedHTTPClient(a.httpClient, a.httpTimeout))
	token, err := a.config.Exchange(exchangeCtx, code,
		oauth2.SetAuthURLParam("code_verifier", verifier),
	)
	if err != nil {
		errCode := "token_exchange_failed"
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && isSafeOAuthErrorCode(re.ErrorCode) {
			errCode = re.ErrorCode
		}
		a.redirectAuthError(c, errCode, "Token exchange failed")
		return
	}

	// Optionally validate ID token using OIDC discovery + JWKS
	var idClaims map[string]any
	if a.validateIDToken {
		if raw := token.Extra("id_token"); raw != nil {
			idToken, _ := raw.(string)
			claims, err := validateIDTokenWithIssuerCached(c.Request.Context(), boundedHTTPClient(a.httpClient, a.httpTimeout), a.oidcCache, idToken, a.oidcIssuer, a.config.ClientID, expectedNonce, a.allowedOIDCAlgs)
			if err != nil {
				c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape("invalid_id_token")+"&error_description="+url.QueryEscape("Invalid ID token"))
				return
			}
			idClaims = claims
		} else {
			c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape("missing_id_token")+"&error_description="+url.QueryEscape("Missing ID token"))
			return
		}
	}

	var user model.User
	if ip, ok := a.provider.(OAuth2IDTokenUserProvider); ok && idClaims != nil {
		user, err = ip.ProvideForLoginWithIDToken(token.AccessToken, idClaims)
	} else {
		user, err = a.provider.ProvideForLogin(token.AccessToken)
	}
	if err != nil {
		c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape("login_failed")+"&error_description="+url.QueryEscape("Login failed"))
		return
	}

	if user == nil {
		c.Redirect(302, a.loginSuccessRedirect+"?error="+url.QueryEscape("user_not_found")+"&error_description="+url.QueryEscape("User not found"))
		return
	}

	var extraClaims map[string]any
	if a.onLogin != nil {
		extraClaims, err = a.onLogin(c, user)
		if err != nil {
			a.redirectAuthError(c, "login_hook_failed", "Login failed")
			return
		}
	}

	jwt, err := a.createToken(c.Request.Context(), user, extraClaims)
	if err != nil {
		// Host-supplied claims can be unserializable; fail login cleanly instead of a 500.
		a.redirectAuthError(c, "token_creation_failed", "Login failed")
		return
	}

	// Cookie-based auth: set HTTP-only cookie and redirect without token in URL
	if a.useCookies {
		c.SetSameSite(http.SameSiteLaxMode)
		c.SetCookie(
			a.cookieName,   // name
			jwt,            // value
			int(a.exp),     // max age in seconds
			"/",            // path
			a.cookieDomain, // domain
			a.cookieSecure, // secure (HTTPS only)
			true,           // httpOnly (not accessible via JavaScript)
		)
		c.Redirect(302, a.loginSuccessRedirect)
		return
	}

	// Bearer token auth: pass token in URL (legacy behavior)
	c.Redirect(302, a.loginSuccessRedirect+"?token="+jwt)
}

// logout queues the cookie deletion first so it survives a hook that writes a response, then runs OnLogout (which reads c.Request).
func (a *OAuth2BearerAuthenticator) logout(c *gin.Context) {
	if a.useCookies {
		c.SetSameSite(http.SameSiteLaxMode)
		c.SetCookie(
			a.cookieName,   // name
			"",             // value (empty to clear)
			-1,             // max age -1 = delete immediately
			"/",            // path
			a.cookieDomain, // domain
			a.cookieSecure, // secure
			true,           // httpOnly
		)
	}
	if a.onLogout != nil {
		a.onLogout(c)
	}
	c.JSON(200, gin.H{"message": "Logged out successfully"})
}

// effectiveTimeout returns the configured outbound HTTP timeout, or the default when unset.
func (a *OAuth2BearerAuthenticator) effectiveTimeout() time.Duration {
	if a.httpTimeout <= 0 {
		return defaultOAuthHTTPTimeout
	}
	return a.httpTimeout
}

// EnableOIDCValidation enforces validation of ID token against the given issuer using JWKS.
func (a *OAuth2BearerAuthenticator) EnableOIDCValidation(issuer string) *OAuth2BearerAuthenticator {
	a.oidcIssuer = issuer
	a.validateIDToken = true
	return a
}

// SetAllowedOIDCAlgs pins the JWS algorithms accepted for OIDC ID tokens; empty restores the default asymmetric set.
func (a *OAuth2BearerAuthenticator) SetAllowedOIDCAlgs(algs []string) *OAuth2BearerAuthenticator {
	a.allowedOIDCAlgs = slices.Clone(algs)
	return a
}

// SetSigningAlg configures the symmetric HMAC algorithm for signing and optional transition verification algorithms.
func (a *OAuth2BearerAuthenticator) SetSigningAlg(alg string, verifyAlgs ...string) *OAuth2BearerAuthenticator {
	a.signingAlg = alg
	a.verifyAlgs = slices.Clone(verifyAlgs)
	return a
}

// EnableCookieAuth enables HttpOnly cookie-based auth (instead of passing the JWT in the redirect URL).
func (a *OAuth2BearerAuthenticator) EnableCookieAuth(cookieName, cookieDomain string, secure bool) *OAuth2BearerAuthenticator {
	a.useCookies = true
	a.cookieName = cookieName
	a.cookieDomain = cookieDomain
	a.cookieSecure = secure
	// Notify the instance if callback is set
	if a.onCookieAuthEnabled != nil {
		a.onCookieAuthEnabled()
	}
	return a
}

// OnLogout registers a callback invoked after the access-cookie deletion is queued; it reads the incoming c.Request to revoke the session or clear extra cookies, and the deletion survives even if the hook writes a response.
func (a *OAuth2BearerAuthenticator) OnLogout(fn func(*gin.Context)) *OAuth2BearerAuthenticator {
	a.onLogout = fn
	return a
}

// OnLogin registers a post-login hook whose returned claims merge into the JWT without overriding reserved claims.
func (a *OAuth2BearerAuthenticator) OnLogin(fn func(*gin.Context, model.User) (map[string]any, error)) *OAuth2BearerAuthenticator {
	a.onLogin = fn
	return a
}

// EnableStateCookie binds every OAuth state to an HttpOnly login-initiation cookie, so a callback only completes in the browser that started the login.
func (a *OAuth2BearerAuthenticator) EnableStateCookie() *OAuth2BearerAuthenticator {
	a.stateCookie = true
	return a
}

// SetStateStore sets a custom OAuthStateStore (e.g. Redis via FuncStateStore) for multi-instance deployments.
func (a *OAuth2BearerAuthenticator) SetStateStore(store OAuthStateStore) *OAuth2BearerAuthenticator {
	a.stateStore = store
	return a
}

func (a *OAuth2BearerAuthenticator) createToken(ctx context.Context, user model.User, extraClaims map[string]any) (string, error) {
	if a.sessionManager != nil {
		sm := a.sessionManager
		now := sm.now()
		ttl := time.Duration(a.exp) * time.Second
		if ttl <= 0 {
			ttl = sm.cfg.AccessTTL
		}
		sid, _ := extraClaims["sid"].(string)
		st, _ := extraClaims["st"].(string)
		if st == "" {
			st = sm.cfg.DefaultSessionType
		}
		jti := uuid.New().String()
		if err := sm.allowToken(ctx, jti, user.ID().String(), sid, ttl); err != nil {
			return "", err
		}
		return sm.mintAccessToken(now, ttl, sid, jti, user.ID().String(), st, now, []string{"oauth"}, "", nil, extraClaims)
	}
	currTime := time.Now().Unix()
	claims := jwt.MapClaims{}
	// Host claims are merged first; reserved registered claims below always win.
	for k, v := range extraClaims {
		claims[k] = v
	}
	claims["iss"] = sessionJWTIssuer
	claims["aud"] = sessionJWTAudience
	claims["sub"] = user.ID()
	claims["exp"] = time.Now().Add(time.Second * time.Duration(a.exp)).Unix()
	claims["iat"] = currTime
	claims["nbf"] = currTime
	claims["jti"] = uuid.New().String()

	method, err := resolveHMACMethod(a.signingAlg)
	if err != nil {
		return "", err
	}
	if _, err := resolveHMACVerifyAlgs(a.signingAlg, a.verifyAlgs); err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	return token.SignedString(a.secret)
}

func (a *OAuth2BearerAuthenticator) extractToken(tokenString string) (*uuid.UUID, map[string]any) {
	validAlgs, err := resolveHMACVerifyAlgs(a.signingAlg, a.verifyAlgs)
	if err != nil {
		return nil, nil
	}
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		return a.secret, nil
	},
		jwt.WithValidMethods(validAlgs),
		jwt.WithIssuer(sessionJWTIssuer),
		jwt.WithAudience(sessionJWTAudience),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, nil
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		subClaim, ok := claims["sub"]
		if !ok {
			return nil, nil
		}

		subStr, ok := subClaim.(string)
		if !ok {
			return nil, nil
		}

		subject, err := uuid.Parse(subStr)
		if err != nil {
			return nil, nil
		}

		return &subject, map[string]any(claims)
	}

	return nil, nil
}
