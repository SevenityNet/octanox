package social

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/auth"
	"golang.org/x/oauth2"
)

const (
	defaultStateCookieName = "octanox_social_state"
	defaultStateTTL        = 5 * time.Minute
	defaultHTTPTimeout     = 10 * time.Second
	defaultMaxUserInfo     = 1 << 20
)

type Mode string

const (
	ModeLogin Mode = "login"
	ModeLink  Mode = "link"
)

type ExternalIdentity struct {
	Subject  string
	Username string
	Email    string
	Raw      map[string]any
}

type ProviderConfig struct {
	Name             string
	OAuth2           oauth2.Config
	UserInfoURL      string
	ParseUserInfo    func(body []byte) (*ExternalIdentity, error)
	HTTPTimeout      time.Duration
	MaxUserInfoBytes int64
	HTTPClient       *http.Client
}

type Config struct {
	StateStore      auth.OAuthStateStore
	AllowedOrigin   string
	StateCookieName string
	CookiePath      string
	CookieDomain    string
	CookieSecure    bool
	StateTTL        time.Duration
	HTTPClient      *http.Client
	Now             func() time.Time
}

type CallbackResult struct {
	Mode          Mode
	Provider      string
	Identity      *ExternalIdentity
	RedirectTo    string
	LinkSubject   string
	LinkSessionID string
}

type statePayload struct {
	Mode          Mode      `json:"mode"`
	Provider      string    `json:"provider"`
	CodeVerifier  string    `json:"code_verifier"`
	RedirectTo    string    `json:"redirect_to,omitempty"`
	LinkSubject   string    `json:"link_subject,omitempty"`
	LinkSessionID string    `json:"link_session_id,omitempty"`
	ExpiresAt     time.Time `json:"expires_at"`
}

type Service struct {
	cfg       Config
	mu        sync.RWMutex
	providers map[string]ProviderConfig
}

func NewService(cfg Config) (*Service, error) {
	if cfg.StateStore == nil {
		return nil, errors.New("social: state store is required")
	}
	if cfg.StateCookieName == "" {
		cfg.StateCookieName = defaultStateCookieName
	}
	if cfg.StateTTL <= 0 {
		cfg.StateTTL = defaultStateTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{
		cfg:       cfg,
		providers: make(map[string]ProviderConfig),
	}, nil
}

func (s *Service) RegisterProvider(cfg ProviderConfig) error {
	if cfg.Name == "" {
		return errors.New("social: provider name is required")
	}
	if cfg.OAuth2.Endpoint.AuthURL == "" || cfg.OAuth2.Endpoint.TokenURL == "" {
		return errors.New("social: provider oauth2 endpoints are required")
	}
	if cfg.UserInfoURL == "" {
		return errors.New("social: provider userinfo URL is required")
	}
	if cfg.ParseUserInfo == nil {
		return errors.New("social: provider ParseUserInfo is required")
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = defaultHTTPTimeout
	}
	if cfg.MaxUserInfoBytes <= 0 {
		cfg.MaxUserInfoBytes = defaultMaxUserInfo
	}
	s.mu.Lock()
	s.providers[cfg.Name] = cfg
	s.mu.Unlock()
	return nil
}

func (s *Service) getProvider(name string) (ProviderConfig, error) {
	s.mu.RLock()
	p, ok := s.providers[name]
	s.mu.RUnlock()
	if !ok {
		return ProviderConfig{}, fmt.Errorf("social: unknown provider %q", name)
	}
	return p, nil
}

func (s *Service) now() time.Time {
	return s.cfg.Now().UTC()
}

func (s *Service) BeginLogin(ctx context.Context, c *gin.Context, providerName, redirectTo string) (string, error) {
	return s.beginFlow(ctx, c, providerName, ModeLogin, "", "", redirectTo)
}

func (s *Service) BeginLink(ctx context.Context, c *gin.Context, providerName, subject, sessionID, redirectTo string) (string, error) {
	if subject == "" || sessionID == "" {
		return "", errors.New("social: subject and sessionID are required for account linking")
	}
	return s.beginFlow(ctx, c, providerName, ModeLink, subject, sessionID, redirectTo)
}

func (s *Service) beginFlow(ctx context.Context, c *gin.Context, providerName string, mode Mode, subject, sessionID, redirectTo string) (string, error) {
	if c == nil {
		return "", errors.New("social: gin context is required")
	}
	provider, err := s.getProvider(providerName)
	if err != nil {
		return "", err
	}
	cleanedRedirect := ""
	if redirectTo != "" {
		cleanedRedirect, err = ValidateSafeRedirect(redirectTo, s.cfg.AllowedOrigin)
		if err != nil {
			return "", err
		}
	}
	state, err := randomHex(32)
	if err != nil {
		return "", fmt.Errorf("social: failed to generate state: %w", err)
	}
	verifier, challenge := auth.GeneratePKCE()
	payload := statePayload{
		Mode:          mode,
		Provider:      provider.Name,
		CodeVerifier:  verifier,
		RedirectTo:    cleanedRedirect,
		LinkSubject:   subject,
		LinkSessionID: sessionID,
		ExpiresAt:     s.now().Add(s.cfg.StateTTL),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	key := stateKey(mode, state)
	if err := s.cfg.StateStore.Set(ctx, key, string(raw), s.cfg.StateTTL); err != nil {
		return "", err
	}
	s.setStateCookie(c, provider, state, int(s.cfg.StateTTL.Seconds()))
	authURL := provider.OAuth2.AuthCodeURL(state,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
	return authURL, nil
}

func (s *Service) CompleteCallback(ctx context.Context, c *gin.Context, providerName string) (*CallbackResult, error) {
	if c == nil {
		return nil, errors.New("social: gin context is required")
	}
	provider, err := s.getProvider(providerName)
	if err != nil {
		return nil, err
	}
	bound, _ := c.Cookie(s.cfg.StateCookieName)
	s.setStateCookie(c, provider, "", -1)

	state := c.Query("state")
	cookieMatches := state != "" && bound != "" && subtle.ConstantTimeCompare([]byte(bound), []byte(state)) == 1
	if errParam := c.Query("error"); errParam != "" {
		// Only pop state when the binding cookie matches so a third party cannot burn another user's pending flow.
		if cookieMatches {
			_, _ = s.cfg.StateStore.Pop(ctx, stateKey(ModeLogin, state))
			_, _ = s.cfg.StateStore.Pop(ctx, stateKey(ModeLink, state))
		}
		code := sanitizeOAuthError(errParam)
		return nil, auth.ErrUnauthorized.WithMessage("OAuth authorization denied").WithDetails(map[string]any{"oauth_error": code})
	}
	code := c.Query("code")
	if !cookieMatches || code == "" {
		return nil, auth.ErrStateInvalid
	}

	raw, err := s.cfg.StateStore.Pop(ctx, stateKey(ModeLogin, state))
	if err != nil {
		return nil, err
	}
	if raw == "" {
		raw, err = s.cfg.StateStore.Pop(ctx, stateKey(ModeLink, state))
		if err != nil {
			return nil, err
		}
	}
	if raw == "" {
		return nil, auth.ErrStateInvalid
	}
	var payload statePayload
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, auth.ErrStateInvalid
	}
	if payload.Provider != provider.Name || s.now().After(payload.ExpiresAt) || payload.CodeVerifier == "" {
		return nil, auth.ErrStateInvalid
	}
	if payload.Mode == ModeLink && (payload.LinkSubject == "" || payload.LinkSessionID == "") {
		return nil, auth.ErrStateInvalid
	}

	client := boundedClient(provider.HTTPClient, s.cfg.HTTPClient, provider.HTTPTimeout)
	reqCtx, cancel := context.WithTimeout(ctx, provider.HTTPTimeout)
	defer cancel()
	exchangeCtx := context.WithValue(reqCtx, oauth2.HTTPClient, client)

	tok, err := provider.OAuth2.Exchange(exchangeCtx, code, oauth2.SetAuthURLParam("code_verifier", payload.CodeVerifier))
	if err != nil {
		return nil, auth.ErrUnauthorized.WithMessage("OAuth token exchange failed").Wrap(err)
	}
	identity, err := fetchIdentity(reqCtx, client, provider, tok.AccessToken)
	if err != nil {
		return nil, err
	}
	return &CallbackResult{
		Mode:          payload.Mode,
		Provider:      provider.Name,
		Identity:      identity,
		RedirectTo:    payload.RedirectTo,
		LinkSubject:   payload.LinkSubject,
		LinkSessionID: payload.LinkSessionID,
	}, nil
}

// ValidateSafeRedirect accepts only relative paths or exact allowedOrigin matches, blocking traversal and scheme/host tricks.
func ValidateSafeRedirect(rawRedirect, allowedOrigin string) (string, error) {
	if rawRedirect == "" || hasUnsafeChars(rawRedirect) || strings.HasPrefix(rawRedirect, "//") {
		return "", auth.ErrRedirectInvalid
	}
	u, err := url.Parse(rawRedirect)
	if err != nil || u.User != nil || u.Opaque != "" {
		return "", auth.ErrRedirectInvalid
	}
	if hasTraversalOrBackslash(u.Path) || hasTraversalOrBackslash(u.RawPath) {
		return "", auth.ErrRedirectInvalid
	}
	if u.Scheme == "" && u.Host == "" {
		if !strings.HasPrefix(rawRedirect, "/") || strings.HasPrefix(u.Path, "//") {
			return "", auth.ErrRedirectInvalid
		}
		cleaned := path.Clean(u.Path)
		if !strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "//") {
			return "", auth.ErrRedirectInvalid
		}
		out := (&url.URL{Path: cleaned, RawQuery: u.RawQuery, Fragment: u.Fragment}).String()
		if !strings.HasPrefix(out, "/") || strings.HasPrefix(out, "//") {
			return "", auth.ErrRedirectInvalid
		}
		return out, nil
	}
	if allowedOrigin == "" {
		return "", auth.ErrRedirectInvalid
	}
	base, err := url.Parse(allowedOrigin)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return "", auth.ErrRedirectInvalid
	}
	if !strings.EqualFold(u.Scheme, base.Scheme) || !strings.EqualFold(u.Host, base.Host) {
		return "", auth.ErrRedirectInvalid
	}
	if strings.HasPrefix(u.Path, "//") {
		return "", auth.ErrRedirectInvalid
	}
	cleaned := ""
	if u.Path != "" {
		cleaned = path.Clean(u.Path)
		if !strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "//") {
			return "", auth.ErrRedirectInvalid
		}
	}
	out := (&url.URL{
		Scheme:   strings.ToLower(base.Scheme),
		Host:     base.Host,
		Path:     cleaned,
		RawQuery: u.RawQuery,
		Fragment: u.Fragment,
	}).String()
	return out, nil
}

func hasUnsafeChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
	}
	return false
}

func hasTraversalOrBackslash(p string) bool {
	if p == "" {
		return false
	}
	if strings.Contains(p, "\\") {
		return true
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	if unescaped, err := url.PathUnescape(p); err == nil && unescaped != p {
		if strings.Contains(unescaped, "\\") {
			return true
		}
		for _, seg := range strings.Split(unescaped, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func (s *Service) cookiePath(provider ProviderConfig) string {
	if s.cfg.CookiePath != "" {
		return s.cfg.CookiePath
	}
	if u, err := url.Parse(provider.OAuth2.RedirectURL); err == nil && strings.HasPrefix(u.Path, "/") {
		return u.Path
	}
	return "/"
}

func (s *Service) setStateCookie(c *gin.Context, provider ProviderConfig, val string, maxAge int) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(s.cfg.StateCookieName, val, maxAge, s.cookiePath(provider), s.cfg.CookieDomain, s.cfg.CookieSecure, true)
}

var knownOAuthErrors = map[string]string{
	"access_denied":             "access_denied",
	"invalid_request":           "invalid_request",
	"unauthorized_client":       "unauthorized_client",
	"unsupported_response_type": "unsupported_response_type",
	"invalid_scope":             "invalid_scope",
	"server_error":              "server_error",
	"temporarily_unavailable":   "temporarily_unavailable",
}

func sanitizeOAuthError(raw string) string {
	if code, ok := knownOAuthErrors[raw]; ok {
		return code
	}
	return "provider_error"
}

func stateKey(mode Mode, state string) string {
	return "social:" + string(mode) + ":" + state
}

func boundedClient(providerClient, serviceClient *http.Client, timeout time.Duration) *http.Client {
	base := providerClient
	if base == nil {
		base = serviceClient
	}
	if base == nil {
		base = http.DefaultClient
	}
	transport := base.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: base.CheckRedirect,
		Jar:           base.Jar,
		Timeout:       timeout,
	}
}

func fetchIdentity(ctx context.Context, client *http.Client, provider ProviderConfig, accessToken string) (*ExternalIdentity, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, provider.UserInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, auth.ErrUnauthorized.WithMessage("OAuth userinfo request failed").Wrap(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, auth.ErrUnauthorized.WithMessage(fmt.Sprintf("OAuth userinfo returned status %d", resp.StatusCode))
	}
	// Read one byte past MaxUserInfoBytes so oversized bodies fail explicitly instead of silently truncating.
	body, err := io.ReadAll(io.LimitReader(resp.Body, provider.MaxUserInfoBytes+1))
	if err != nil {
		return nil, auth.ErrUnauthorized.WithMessage("OAuth userinfo read failed").Wrap(err)
	}
	if int64(len(body)) > provider.MaxUserInfoBytes {
		return nil, auth.ErrUnauthorized.WithMessage("OAuth userinfo response exceeded size limit")
	}
	identity, err := provider.ParseUserInfo(body)
	if err != nil {
		return nil, auth.ErrUnauthorized.WithMessage("OAuth userinfo parse failed").Wrap(err)
	}
	if identity == nil || strings.TrimSpace(identity.Subject) == "" {
		return nil, auth.ErrUnauthorized.WithMessage("OAuth provider returned empty subject")
	}
	return identity, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
