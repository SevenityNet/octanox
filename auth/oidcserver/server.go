package oidcserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/auth"
)

const (
	defaultAuthCodeTTL    = 5 * time.Minute
	defaultIDTokenTTL     = time.Hour
	defaultNonceTTL      = 10 * time.Minute
	maxTokenRequestBytes = 64 << 10
)

var (
	defaultScopesSupported = []string{"openid", "profile", "email"}
	defaultClaimsSupported = []string{
		"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce",
		"name", "email", "given_name", "family_name", "email_verified",
		"preferred_username", "roles", "groups",
	}
)

type OAuthError struct {
	Code        string
	Description string
	Status      int
}

func (e *OAuthError) Error() string {
	if e == nil {
		return ""
	}
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

type Client struct {
	ID                string
	Name              string
	Icon              string
	SecretHash        string
	RedirectURIs      []string
	SkipAuthorize     bool
	IDTokenSigningAlg string
	Extra             any
}

func (c *Client) EffectiveIDTokenSigningAlg() string {
	if c == nil || c.IDTokenSigningAlg == "" {
		return AlgRS256
	}
	return c.IDTokenSigningAlg
}

func (c *Client) AllowsRedirectURI(uri string) bool {
	if c == nil || uri == "" || strings.TrimSpace(uri) != uri {
		return false
	}
	for _, allowed := range c.RedirectURIs {
		if trimmed := strings.TrimSpace(allowed); trimmed != "" && trimmed == uri {
			return true
		}
	}
	return false
}

type ClientStore interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
	VerifyClientSecret(ctx context.Context, client *Client, rawSecret string) (bool, error)
}

func HashClientSecret(rawSecret string) string {
	return auth.HashClientSecret(rawSecret)
}

func VerifyClientSecretHash(storedHash, rawSecret string) bool {
	if storedHash == "" || rawSecret == "" || !strings.HasPrefix(storedHash, "sha512:") {
		return false
	}
	expected := auth.HashClientSecret(rawSecret)
	return subtle.ConstantTimeCompare([]byte(storedHash), []byte(expected)) == 1
}

type IssuedOAuthTokens struct {
	AccessToken  string
	TokenType    string
	ExpiresIn    int64
	RefreshToken string
}

type AuthorizeParams struct {
	ClientID            string
	RedirectURI         string
	State               string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Prompt              string
	LoginHint           string
}

type IssueAuthCodeParams struct {
	Subject             string
	AuthTime            time.Time
	ClientID            string
	RedirectURI         string
	State               string
	Scope               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
}

type Hooks struct {
	CanIssueToken          func(ctx context.Context, client *Client, subject string, scopes []string) error
	BuildClaims            func(ctx context.Context, subject string, client *Client, scopes []string) (map[string]any, error)
	IssueAccessToken       func(ctx context.Context, client *Client, subject string, scopes []string, authTime time.Time) (*IssuedOAuthTokens, error)
	AuthenticateUser       func(c *gin.Context) (*auth.Principal, error)
	BuildAuthorizeRedirect func(c *gin.Context, client *Client, params AuthorizeParams) (string, error)
}

type Endpoints struct {
	IssuerURL             string
	AuthorizationEndpoint string
	TokenEndpoint         string
	UserInfoEndpoint      string
	JWKSURI               string
	ScopesSupported       []string
	ClaimsSupported       []string
}

type Config struct {
	Endpoints           Endpoints
	KeyStore            KeyStore
	ClientStore         ClientStore
	StateStore          auth.OAuthStateStore
	SessionManager      *auth.SessionManager
	SecretBox           *auth.SecretBox
	Hooks               Hooks
	SupportedAlgs       []string
	KeyIDPrefix         string
	KeyMaxAge           time.Duration
	KeyPublishLead      time.Duration
	KeyRetiredRetention time.Duration
	AuthCodeTTL         time.Duration
	IDTokenTTL          time.Duration
	Now                 func() time.Time
}

type Server struct {
	cfg             Config
	issuer          string
	authEndpoint    string
	tokenEndpoint   string
	userInfoURI     string
	jwksURI         string
	algs            []string
	scopesSupported []string
	claimsSupported []string
}

type authCodePayload struct {
	Subject             string `json:"sub"`
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri,omitempty"`
	State               string `json:"state"`
	Scope               string `json:"scope,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	AuthTimeUnix        int64  `json:"auth_time,omitempty"`
	CodeChallenge       string `json:"code_challenge,omitempty"`
	CodeChallengeMethod string `json:"code_challenge_method,omitempty"`
}

func New(cfg Config) (*Server, error) {
	issuer := strings.TrimRight(strings.TrimSpace(cfg.Endpoints.IssuerURL), "/")
	if issuer == "" {
		return nil, errors.New("oidcserver: IssuerURL is required")
	}
	if cfg.KeyStore == nil {
		return nil, errors.New("oidcserver: KeyStore is required")
	}
	if cfg.ClientStore == nil {
		return nil, errors.New("oidcserver: ClientStore is required")
	}
	if cfg.StateStore == nil {
		cfg.StateStore = auth.NewMemoryStateStore()
	}
	algs := cfg.SupportedAlgs
	if len(algs) == 0 {
		algs = slices.Clone(SupportedAlgs)
	} else {
		algs = slices.Clone(algs)
		for _, alg := range algs {
			if _, err := signingMethodForAlg(alg); err != nil {
				return nil, err
			}
		}
	}
	if cfg.KeyIDPrefix == "" {
		cfg.KeyIDPrefix = "oidc-key-"
	}
	if cfg.KeyMaxAge <= 0 {
		cfg.KeyMaxAge = DefaultKeyMaxAge
	}
	if cfg.KeyPublishLead <= 0 {
		cfg.KeyPublishLead = DefaultKeyPublishLead
	}
	if cfg.KeyPublishLead >= cfg.KeyMaxAge {
		return nil, errors.New("oidcserver: KeyPublishLead must be less than KeyMaxAge")
	}
	if cfg.KeyRetiredRetention <= 0 {
		cfg.KeyRetiredRetention = DefaultKeyRetiredRetention
	}
	if cfg.AuthCodeTTL <= 0 {
		cfg.AuthCodeTTL = defaultAuthCodeTTL
	}
	if cfg.IDTokenTTL <= 0 {
		cfg.IDTokenTTL = defaultIDTokenTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	scopes := cfg.Endpoints.ScopesSupported
	if len(scopes) == 0 {
		scopes = slices.Clone(defaultScopesSupported)
	} else {
		scopes = slices.Clone(scopes)
	}
	claims := cfg.Endpoints.ClaimsSupported
	if len(claims) == 0 {
		claims = slices.Clone(defaultClaimsSupported)
	} else {
		claims = slices.Clone(claims)
	}

	return &Server{
		cfg:             cfg,
		issuer:          issuer,
		authEndpoint:    resolveEndpoint(issuer, cfg.Endpoints.AuthorizationEndpoint, "/oauth2/authorize"),
		tokenEndpoint:   resolveEndpoint(issuer, cfg.Endpoints.TokenEndpoint, "/oauth2/token"),
		userInfoURI:     resolveEndpoint(issuer, cfg.Endpoints.UserInfoEndpoint, "/userinfo"),
		jwksURI:         resolveEndpoint(issuer, cfg.Endpoints.JWKSURI, "/.well-known/jwks.json"),
		algs:            algs,
		scopesSupported: scopes,
		claimsSupported: claims,
	}, nil
}

func (s *Server) now() time.Time {
	return s.cfg.Now().UTC()
}

func resolveEndpoint(issuer, configured, fallbackPath string) string {
	v := strings.TrimSpace(configured)
	if v == "" {
		return issuer + fallbackPath
	}
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		return v
	}
	if !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	return issuer + v
}

func (s *Server) DiscoveryHandler() gin.HandlerFunc {
	doc := gin.H{
		"issuer":                                s.issuer,
		"authorization_endpoint":                s.authEndpoint,
		"token_endpoint":                        s.tokenEndpoint,
		"userinfo_endpoint":                     s.userInfoURI,
		"jwks_uri":                              s.jwksURI,
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": s.algs,
		"scopes_supported":                      s.scopesSupported,
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"claims_supported":                      s.claimsSupported,
	}
	return func(c *gin.Context) {
		c.Header("Cache-Control", "public, max-age=86400")
		c.JSON(http.StatusOK, doc)
	}
}

func (s *Server) JWKSHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := c.Request.Context()
		cutoff := s.now().Add(-s.cfg.KeyRetiredRetention)
		keys, err := s.loadJWKs(ctx, cutoff)
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to load OIDC public keys")
			return
		}
		if len(keys) == 0 {
			bootstrapAlg := AlgRS256
			if !slices.Contains(s.algs, AlgRS256) && len(s.algs) > 0 {
				bootstrapAlg = s.algs[0]
			}
			if _, _, err := s.getOrBootstrapSigningKey(ctx, bootstrapAlg); err != nil {
				writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to initialize OIDC public keys")
				return
			}
			keys, err = s.loadJWKs(ctx, cutoff)
			if err != nil {
				writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to load OIDC public keys")
				return
			}
		}
		// Short cache keeps newly pre-published keys visible well before rotation lead elapses.
		c.Header("Cache-Control", "public, max-age=3600")
		c.JSON(http.StatusOK, gin.H{"keys": keys})
	}
}

func (s *Server) loadJWKs(ctx context.Context, cutoff time.Time) ([]map[string]any, error) {
	records, err := s.cfg.KeyStore.ListJWKSKeys(ctx, cutoff)
	if err != nil {
		return nil, err
	}
	keys := make([]map[string]any, 0, len(records))
	var parseErr error
	for _, rec := range records {
		signer, err := ParseSigningKey(rec, s.cfg.SecretBox)
		if err != nil {
			parseErr = err
			continue
		}
		jwk, err := BuildJWK(rec.KID, rec.EffectiveAlgorithm(), signer.Public())
		if err != nil {
			parseErr = err
			continue
		}
		keys = append(keys, jwk)
	}
	if len(records) > 0 && len(keys) == 0 && parseErr != nil {
		return nil, parseErr
	}
	return keys, nil
}

func (s *Server) AuthorizeHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		responseType := c.Query("response_type")
		clientID := c.Query("client_id")
		redirectURI := c.Query("redirect_uri")
		scope := c.Query("scope")
		state := c.Query("state")
		nonce := c.Query("nonce")
		codeChallenge := c.Query("code_challenge")
		codeChallengeMethod := c.Query("code_challenge_method")

		if responseType == "" || clientID == "" || redirectURI == "" || state == "" {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Missing required parameters")
			return
		}
		if responseType != "code" {
			writeOAuthError(c, http.StatusBadRequest, "unsupported_response_type", "Only 'code' response type is supported")
			return
		}
		if err := validatePKCEParams(codeChallenge, codeChallengeMethod); err != nil {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}

		ctx := c.Request.Context()
		client, err := s.cfg.ClientStore.GetClient(ctx, clientID)
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to load client")
			return
		}
		if client == nil {
			writeOAuthError(c, http.StatusBadRequest, "invalid_client", "Unknown client ID")
			return
		}
		if !client.AllowsRedirectURI(redirectURI) {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Redirect URI mismatch")
			return
		}
		if s.cfg.Hooks.BuildAuthorizeRedirect == nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Authorization redirect hook is not configured")
			return
		}

		if nonce != "" {
			if err := s.cfg.StateStore.Set(ctx, nonceStateKey(client.ID, state), nonce, defaultNonceTTL); err != nil {
				writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to store OIDC nonce")
				return
			}
		}

		prompt := sanitizeAuthorizePrompt(c.Query("prompt"))
		loginHint := sanitizeAuthorizeLoginHint(c.Query("login_hint"))

		target, err := s.cfg.Hooks.BuildAuthorizeRedirect(c, client, AuthorizeParams{
			ClientID:            client.ID,
			RedirectURI:         redirectURI,
			State:               state,
			Scope:               scope,
			Nonce:               nonce,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			Prompt:              prompt,
			LoginHint:           loginHint,
		})
		if err != nil {
			var oe *OAuthError
			if errors.As(err, &oe) && oe != nil {
				status := oe.Status
				if status <= 0 {
					status = http.StatusBadRequest
				}
				writeOAuthError(c, status, oe.Code, oe.Description)
				return
			}
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to build authorization redirect")
			return
		}
		if target == "" {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Authorization redirect URL is empty")
			return
		}
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.Redirect(http.StatusFound, target)
	}
}

func sanitizeAuthorizePrompt(raw string) string {
	switch raw {
	case "create", "login":
		return raw
	default:
		return ""
	}
}

func sanitizeAuthorizeLoginHint(raw string) string {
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

func (s *Server) PreflightHandler(clientIDParam string) gin.HandlerFunc {
	if clientIDParam == "" {
		clientIDParam = "appID"
	}
	return func(c *gin.Context) {
		clientID := c.Param(clientIDParam)
		if clientID == "" {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Client ID is missing")
			return
		}
		redirectURI := c.Query("redirect_url")
		if redirectURI == "" {
			redirectURI = c.Query("redirect_uri")
		}
		if redirectURI == "" {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Redirect URL is missing")
			return
		}

		client, err := s.cfg.ClientStore.GetClient(c.Request.Context(), clientID)
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to load client")
			return
		}
		if client == nil {
			writeOAuthError(c, http.StatusBadRequest, "invalid_client", "App not found")
			return
		}
		if !client.AllowsRedirectURI(redirectURI) {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Redirect URL is invalid")
			return
		}

		scopes := parseScopes(c.Query("scope"))
		supportsOIDC := hasScope(scopes, "openid")
		var requiredScopes []string
		if supportsOIDC {
			requiredScopes = scopes
		}

		c.JSON(http.StatusOK, gin.H{
			"app_name":        client.Name,
			"app_icon":        client.Icon,
			"supports_oidc":   supportsOIDC,
			"required_scopes": requiredScopes,
			"skip_authorize":  client.SkipAuthorize,
		})
	}
}

// IssueAuthorizationCode mints and stores a single-use authorization code for an authenticated subject.
func (s *Server) IssueAuthorizationCode(ctx context.Context, params IssueAuthCodeParams) (string, error) {
	return s.issueAuthorizationCode(ctx, params, false)
}

func (s *Server) issueAuthorizationCode(ctx context.Context, params IssueAuthCodeParams, allowEmptyRedirectURI bool) (string, error) {
	if params.Subject == "" {
		return "", &OAuthError{Code: "unauthorized", Description: "User is not authenticated", Status: http.StatusUnauthorized}
	}
	if params.State == "" {
		return "", &OAuthError{Code: "invalid_request", Description: "State is missing", Status: http.StatusBadRequest}
	}
	if params.ClientID == "" {
		return "", &OAuthError{Code: "invalid_request", Description: "Client ID is missing", Status: http.StatusBadRequest}
	}
	if !allowEmptyRedirectURI && params.RedirectURI == "" {
		return "", &OAuthError{Code: "invalid_request", Description: "Redirect URI is missing", Status: http.StatusBadRequest}
	}
	if err := validatePKCEParams(params.CodeChallenge, params.CodeChallengeMethod); err != nil {
		return "", &OAuthError{Code: "invalid_request", Description: err.Error(), Status: http.StatusBadRequest}
	}

	client, err := s.cfg.ClientStore.GetClient(ctx, params.ClientID)
	if err != nil {
		return "", &OAuthError{Code: "server_error", Description: "Failed to load client", Status: http.StatusInternalServerError}
	}
	if client == nil {
		return "", &OAuthError{Code: "invalid_client", Description: "Unknown client ID", Status: http.StatusBadRequest}
	}
	if params.RedirectURI != "" && !client.AllowsRedirectURI(params.RedirectURI) {
		return "", &OAuthError{Code: "invalid_request", Description: "Redirect URI mismatch", Status: http.StatusBadRequest}
	}

	code, err := generateAuthCode()
	if err != nil {
		return "", &OAuthError{Code: "server_error", Description: "Failed to generate authorization code", Status: http.StatusInternalServerError}
	}

	payload := authCodePayload{
		Subject:             params.Subject,
		ClientID:            client.ID,
		RedirectURI:         params.RedirectURI,
		State:               params.State,
		Scope:               params.Scope,
		Nonce:               params.Nonce,
		CodeChallenge:       params.CodeChallenge,
		CodeChallengeMethod: params.CodeChallengeMethod,
	}
	if !params.AuthTime.IsZero() {
		payload.AuthTimeUnix = params.AuthTime.UTC().Unix()
	}

	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", &OAuthError{Code: "server_error", Description: "Failed to encode authorization state", Status: http.StatusInternalServerError}
	}
	if err := s.cfg.StateStore.Set(ctx, authCodeKey(code), string(encoded), s.cfg.AuthCodeTTL); err != nil {
		return "", &OAuthError{Code: "server_error", Description: "Failed to store authorization code", Status: http.StatusInternalServerError}
	}
	return code, nil
}

func (s *Server) ApproveHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		principal, err := s.authenticateUser(c)
		if err != nil {
			var ae *auth.AuthError
			if errors.As(err, &ae) && ae != nil && ae.Status > 0 {
				writeOAuthError(c, ae.Status, ae.Code, ae.Error())
				return
			}
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Authentication check failed")
			return
		}
		if principal == nil || principal.Subject == "" {
			writeOAuthError(c, http.StatusUnauthorized, "unauthorized", "User is not authenticated")
			return
		}

		scope := firstParam(c, "scope")
		code, err := s.issueAuthorizationCode(c.Request.Context(), IssueAuthCodeParams{
			Subject:             principal.Subject,
			AuthTime:            principal.AuthTime,
			ClientID:            firstParam(c, "aid", "client_id"),
			RedirectURI:         firstParam(c, "redirect_uri", "redirect_url"),
			State:               firstParam(c, "state"),
			Scope:               scope,
			Nonce:               firstParam(c, "nonce"),
			CodeChallenge:       firstParam(c, "code_challenge"),
			CodeChallengeMethod: firstParam(c, "code_challenge_method"),
		}, true)
		if err != nil {
			var oe *OAuthError
			if errors.As(err, &oe) && oe != nil {
				status := oe.Status
				if status <= 0 {
					status = http.StatusInternalServerError
				}
				writeOAuthError(c, status, oe.Code, oe.Description)
				return
			}
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to issue authorization code")
			return
		}

		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		resp := gin.H{"authorization_code": code}
		if hasScope(parseScopes(scope), "openid") {
			resp["scope"] = scope
		}
		c.JSON(http.StatusOK, resp)
	}
}

func (s *Server) TokenHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")

		if c.Request.Method != http.MethodPost {
			c.Header("Allow", http.MethodPost)
			writeOAuthError(c, http.StatusMethodNotAllowed, "invalid_request", "Token endpoint only supports POST requests")
			return
		}

		form, err := parseTokenForm(c.Request)
		if err != nil {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Failed to parse token request body")
			return
		}

		clientID, clientSecret, usedBasic, credErr := extractClientCredentials(c.Request, form)
		if credErr != nil {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", credErr.Error())
			return
		}

		grantType := form.Get("grant_type")
		if grantType == "" {
			grantType = "authorization_code"
		} else if grantType != "authorization_code" {
			writeOAuthError(c, http.StatusBadRequest, "unsupported_grant_type", "Only authorization_code grant type is supported")
			return
		}

		code := form.Get("code")
		redirectURI := form.Get("redirect_uri")
		codeVerifier := form.Get("code_verifier")

		if code == "" || clientID == "" || clientSecret == "" {
			writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Missing required parameters (code, client_id or client_secret)")
			return
		}

		ctx := c.Request.Context()
		// Authenticate the client before popping the code so unauthenticated callers cannot burn valid codes.
		client, err := s.cfg.ClientStore.GetClient(ctx, clientID)
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to load client")
			return
		}
		if client == nil {
			writeInvalidClient(c, usedBasic)
			return
		}
		validSecret, err := s.cfg.ClientStore.VerifyClientSecret(ctx, client, clientSecret)
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to verify client credentials")
			return
		}
		if !validSecret {
			writeInvalidClient(c, usedBasic)
			return
		}

		rawPayload, err := s.cfg.StateStore.Pop(ctx, authCodeKey(code))
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to consume authorization code")
			return
		}
		if rawPayload == "" {
			writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Invalid or expired authorization code")
			return
		}

		var payload authCodePayload
		if err := json.Unmarshal([]byte(rawPayload), &payload); err != nil {
			writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Invalid authorization code payload")
			return
		}
		if subtle.ConstantTimeCompare([]byte(payload.ClientID), []byte(client.ID)) != 1 {
			writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Authorization code client mismatch")
			return
		}
		if payload.RedirectURI != "" {
			if redirectURI != payload.RedirectURI {
				writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Redirect URI mismatch")
				return
			}
		} else if redirectURI != "" && !client.AllowsRedirectURI(redirectURI) {
			writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Redirect URI mismatch")
			return
		}

		if payload.CodeChallenge != "" {
			if payload.CodeChallengeMethod != "S256" {
				writeOAuthError(c, http.StatusBadRequest, "invalid_request", "Only S256 code_challenge_method is supported")
				return
			}
			if codeVerifier == "" {
				writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Missing code_verifier")
				return
			}
			sum := sha256.Sum256([]byte(codeVerifier))
			expected := base64.RawURLEncoding.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(expected), []byte(payload.CodeChallenge)) != 1 {
				writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
				return
			}
		} else if codeVerifier != "" {
			writeOAuthError(c, http.StatusBadRequest, "invalid_grant", "Unexpected code_verifier for non-PKCE authorization code")
			return
		}

		scopes := parseScopes(payload.Scope)

		if s.cfg.Hooks.CanIssueToken != nil {
			if err := s.cfg.Hooks.CanIssueToken(ctx, client, payload.Subject, scopes); err != nil {
				var oe *OAuthError
				if errors.As(err, &oe) && oe != nil {
					status := oe.Status
					if status == 0 {
						status = http.StatusBadRequest
					}
					writeOAuthError(c, status, oe.Code, oe.Description)
					return
				}
				writeOAuthError(c, http.StatusInternalServerError, "server_error", "Token issuance policy check failed")
				return
			}
		}

		var authTime time.Time
		if payload.AuthTimeUnix > 0 {
			authTime = time.Unix(payload.AuthTimeUnix, 0).UTC()
		}

		issued, err := s.issueAccessTokens(ctx, client, payload.Subject, scopes, authTime)
		if err != nil {
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to generate tokens")
			return
		}

		tokenType := issued.TokenType
		if tokenType == "" {
			tokenType = "Bearer"
		}
		resp := gin.H{
			"access_token": issued.AccessToken,
			"token_type":   tokenType,
		}
		if issued.ExpiresIn > 0 {
			resp["expires_in"] = issued.ExpiresIn
		}
		if issued.RefreshToken != "" {
			resp["refresh_token"] = issued.RefreshToken
		}

		if hasScope(scopes, "openid") {
			nonce := payload.Nonce
			if nonce == "" && payload.State != "" {
				if cached, popErr := s.cfg.StateStore.Pop(ctx, nonceStateKey(client.ID, payload.State)); popErr == nil && cached != "" {
					nonce = cached
				}
			}
			idToken, err := s.CreateIDToken(ctx, client, payload.Subject, nonce, authTime, scopes)
			if err != nil {
				writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to generate ID token")
				return
			}
			resp["id_token"] = idToken
		}

		c.JSON(http.StatusOK, resp)
	}
}

func (s *Server) UserInfoHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		principal, err := s.authenticateUser(c)
		if err != nil {
			var ae *auth.AuthError
			if errors.As(err, &ae) && ae != nil && ae.Status > 0 {
				writeOAuthError(c, ae.Status, ae.Code, ae.Error())
				return
			}
			writeOAuthError(c, http.StatusInternalServerError, "server_error", "Authentication check failed")
			return
		}
		if principal == nil || principal.Subject == "" {
			c.Header("WWW-Authenticate", "Bearer")
			writeOAuthError(c, http.StatusUnauthorized, "unauthorized", "Unauthorized")
			return
		}

		var scopes []string
		if rawScope, ok := principal.Claims["scope"].(string); ok {
			scopes = parseScopes(rawScope)
		}

		resp := make(map[string]any)
		if s.cfg.Hooks.BuildClaims != nil {
			built, err := s.cfg.Hooks.BuildClaims(c.Request.Context(), principal.Subject, nil, scopes)
			if err != nil {
				writeOAuthError(c, http.StatusInternalServerError, "server_error", "Failed to build user claims")
				return
			}
			for k, v := range built {
				resp[k] = v
			}
		}
		resp["sub"] = principal.Subject

		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.JSON(http.StatusOK, resp)
	}
}

func (s *Server) CreateIDToken(ctx context.Context, client *Client, subject, nonce string, authTime time.Time, scopes []string) (string, error) {
	if client == nil || client.ID == "" {
		return "", errors.New("oidcserver: client is required")
	}
	if subject == "" {
		return "", errors.New("oidcserver: subject is required")
	}
	alg := client.EffectiveIDTokenSigningAlg()
	if !slices.Contains(s.algs, alg) {
		return "", fmt.Errorf("oidcserver: signing algorithm %q is not enabled", alg)
	}
	method, err := signingMethodForAlg(alg)
	if err != nil {
		return "", err
	}
	signer, kid, err := s.getOrBootstrapSigningKey(ctx, alg)
	if err != nil {
		return "", err
	}

	now := s.now()
	actualAuthTime := authTime
	if actualAuthTime.IsZero() {
		actualAuthTime = now
	}

	claims := jwt.MapClaims{}
	if s.cfg.Hooks.BuildClaims != nil {
		extra, err := s.cfg.Hooks.BuildClaims(ctx, subject, client, scopes)
		if err != nil {
			return "", err
		}
		for k, v := range extra {
			claims[k] = v
		}
	}
	// Reserved OIDC claims are assigned last so BuildClaims can never spoof iss, sub, aud, or nonce.
	claims["iss"] = s.issuer
	claims["sub"] = subject
	claims["aud"] = client.ID
	claims["exp"] = now.Add(s.cfg.IDTokenTTL).Unix()
	claims["iat"] = now.Unix()
	claims["auth_time"] = actualAuthTime.Unix()
	if len(scopes) > 0 {
		claims["scope"] = strings.Join(scopes, " ")
	}
	if nonce != "" {
		claims["nonce"] = nonce
	} else {
		delete(claims, "nonce")
	}

	tok := jwt.NewWithClaims(method, claims)
	tok.Header["kid"] = kid
	return tok.SignedString(signer)
}

func (s *Server) authenticateUser(c *gin.Context) (*auth.Principal, error) {
	if s.cfg.Hooks.AuthenticateUser != nil {
		return s.cfg.Hooks.AuthenticateUser(c)
	}
	if p, ok := auth.PrincipalFromContext(c); ok {
		return p, nil
	}
	if s.cfg.SessionManager != nil {
		if scheme, rest, ok := strings.Cut(c.GetHeader("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") && strings.TrimSpace(rest) != "" {
			if _, err := s.cfg.SessionManager.Authenticate(c); err != nil {
				return nil, err
			}
			if p, ok := auth.PrincipalFromContext(c); ok {
				return p, nil
			}
		}
	}
	return nil, nil
}

func (s *Server) issueAccessTokens(ctx context.Context, client *Client, subject string, scopes []string, authTime time.Time) (*IssuedOAuthTokens, error) {
	if s.cfg.Hooks.IssueAccessToken != nil {
		return s.cfg.Hooks.IssueAccessToken(ctx, client, subject, scopes, authTime)
	}
	if s.cfg.SessionManager == nil {
		return nil, errors.New("oidcserver: neither IssueAccessToken hook nor SessionManager is configured")
	}
	claims := map[string]any{"client_id": client.ID}
	if len(scopes) > 0 {
		claims["scope"] = strings.Join(scopes, " ")
	}
	pair, err := s.cfg.SessionManager.Issue(ctx, auth.IssueParams{
		Subject:     subject,
		SessionType: "oauth",
		AuthTime:    authTime,
		AMR:         []string{"oauth"},
		Claims:      claims,
	})
	if err != nil {
		return nil, err
	}
	expiresIn := max(int64(pair.AccessExpiresAt.Sub(s.now()).Seconds()), 1)
	return &IssuedOAuthTokens{
		AccessToken:  pair.AccessToken,
		TokenType:    "Bearer",
		ExpiresIn:    expiresIn,
		RefreshToken: pair.RefreshToken,
	}, nil
}

func validatePKCEParams(codeChallenge, codeChallengeMethod string) error {
	if codeChallenge == "" {
		if codeChallengeMethod != "" {
			return errors.New("code_challenge is required when code_challenge_method is specified")
		}
		return nil
	}
	if codeChallengeMethod != "S256" {
		return errors.New("Only S256 code_challenge_method is supported")
	}
	return nil
}

func parseTokenForm(r *http.Request) (url.Values, error) {
	if r.Body == nil {
		return url.Values{}, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxTokenRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTokenRequestBytes {
		return nil, errors.New("request body too large")
	}
	return url.ParseQuery(string(data))
}

func extractClientCredentials(r *http.Request, form url.Values) (clientID, clientSecret string, usedBasic bool, err error) {
	if scheme, rawCreds, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Basic") {
		decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(rawCreds))
		if decErr != nil {
			return "", "", true, errors.New("Malformed HTTP Basic Authorization header")
		}
		rawID, rawSecret, ok := strings.Cut(string(decoded), ":")
		if !ok {
			return "", "", true, errors.New("Malformed HTTP Basic Authorization header")
		}
		// RFC 6749 §2.3.1 URL-encodes Basic credentials; fall back to raw values for non-encoded callers.
		if u, uErr := url.QueryUnescape(rawID); uErr == nil {
			clientID = u
		} else {
			clientID = rawID
		}
		if u, uErr := url.QueryUnescape(rawSecret); uErr == nil {
			clientSecret = u
		} else {
			clientSecret = rawSecret
		}
		usedBasic = true
	}

	formID := form.Get("client_id")
	formSecret := form.Get("client_secret")
	if usedBasic {
		if (formID != "" && formID != clientID) || formSecret != "" {
			return "", "", true, errors.New("Multiple client authentication methods are not allowed")
		}
		return clientID, clientSecret, true, nil
	}
	return formID, formSecret, false, nil
}

func writeInvalidClient(c *gin.Context, usedBasic bool) {
	status := http.StatusBadRequest
	if usedBasic {
		c.Header("WWW-Authenticate", `Basic realm="oauth2"`)
		status = http.StatusUnauthorized
	}
	writeOAuthError(c, status, "invalid_client", "Invalid client credentials")
}

func writeOAuthError(c *gin.Context, status int, code, description string) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	c.JSON(status, gin.H{
		"error":             code,
		"error_description": description,
	})
}

func generateAuthCode() (string, error) {
	var buf [32]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func authCodeKey(code string) string {
	return "oidc_code:" + code
}

func nonceStateKey(clientID, state string) string {
	return "oidc_nonce:" + clientID + ":" + state
}

func parseScopes(raw string) []string {
	return strings.Fields(raw)
}

func hasScope(scopes []string, target string) bool {
	return slices.Contains(scopes, target)
}

func firstParam(c *gin.Context, names ...string) string {
	for _, name := range names {
		if v := c.Query(name); v != "" {
			return v
		}
	}
	for _, name := range names {
		if v := c.PostForm(name); v != "" {
			return v
		}
	}
	return ""
}
