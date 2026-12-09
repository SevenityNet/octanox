package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/model"
)

const clientSecretSHA512Prefix = "sha512:"

// HashClientSecret returns a sha512:-prefixed lowercase hex digest suitable for ClientCredentialRecord.SecretHash.
func HashClientSecret(plaintext string) string {
	digest, _ := DefaultTokenHash(plaintext)
	return clientSecretSHA512Prefix + digest
}

// CompareTokenHash compares two non-empty token hashes in constant time.
func CompareTokenHash(expected, actual string) bool {
	if expected == "" || actual == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
}

type APITokenStore interface {
	Lookup(ctx context.Context, userHint, tokenHash string) (*Principal, error)
}

type APITokenConfig struct {
	Store        APITokenStore
	TokenHeader  string
	UserHeader   string
	BearerPrefix string
	AllowBearer  bool
	HashToken    func(raw string) (string, error)
	SessionType  string
}

type APITokenAuthenticator struct {
	cfg APITokenConfig
}

func NewAPITokenAuthenticator(cfg APITokenConfig) (*APITokenAuthenticator, error) {
	if cfg.Store == nil {
		return nil, errors.New("auth: api token store is required")
	}
	if cfg.UserHeader != "" && cfg.TokenHeader == "" {
		cfg.TokenHeader = "X-API-Token"
	} else if cfg.TokenHeader == "" && cfg.BearerPrefix == "" && !cfg.AllowBearer {
		cfg.TokenHeader = "X-API-Key"
	}
	if cfg.HashToken == nil {
		cfg.HashToken = DefaultTokenHash
	}
	if cfg.SessionType == "" {
		cfg.SessionType = "api_token"
	}
	return &APITokenAuthenticator{cfg: cfg}, nil
}

func (a *APITokenAuthenticator) Method() AuthenticationMethod {
	return AuthenticationMethodApiKey
}

func (a *APITokenAuthenticator) Authenticate(c *gin.Context) (model.User, error) {
	userHint, rawToken, present, malformed := a.extractToken(c)
	if malformed {
		return nil, ErrUnauthorized
	}
	if !present {
		return nil, nil
	}
	tokenHash, err := a.cfg.HashToken(rawToken)
	if err != nil || tokenHash == "" {
		return nil, ErrUnauthorized
	}
	p, err := a.cfg.Store.Lookup(c.Request.Context(), userHint, tokenHash)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Subject == "" {
		return nil, ErrUnauthorized
	}
	principal := *p
	if principal.SessionType == "" {
		principal.SessionType = a.cfg.SessionType
	}
	WithPrincipal(c, &principal)
	if u, ok := principal.Extra.(model.User); ok && u != nil {
		return u, nil
	}
	return NewPrincipalUser(&principal), nil
}

func (a *APITokenAuthenticator) extractToken(c *gin.Context) (userHint, rawToken string, present, malformed bool) {
	if a.cfg.UserHeader != "" {
		u := strings.TrimSpace(c.GetHeader(a.cfg.UserHeader))
		t := strings.TrimSpace(c.GetHeader(a.cfg.TokenHeader))
		if u != "" && t != "" {
			return u, t, true, false
		}
		if u != "" || t != "" {
			return "", "", true, true
		}
	} else if a.cfg.TokenHeader != "" {
		if t := strings.TrimSpace(c.GetHeader(a.cfg.TokenHeader)); t != "" {
			return "", t, true, false
		}
	}
	if a.cfg.BearerPrefix != "" || a.cfg.AllowBearer {
		hdr := c.GetHeader("Authorization")
		if len(hdr) > 7 && strings.EqualFold(hdr[:7], "Bearer ") {
			tok := strings.TrimSpace(hdr[7:])
			if a.cfg.BearerPrefix != "" {
				if strings.HasPrefix(tok, a.cfg.BearerPrefix) {
					if len(tok) == len(a.cfg.BearerPrefix) {
						return "", "", true, true
					}
					return "", tok, true, false
				}
			} else if tok != "" {
				return "", tok, true, false
			}
		}
	}
	return "", "", false, false
}

type ClientCredentialRecord struct {
	ClientID               string
	SecretHash             string
	LegacyPlaintextUpgrade func(ctx context.Context, newHash string) error
	Principal              *Principal
}

type ClientCredentialsStore interface {
	Lookup(ctx context.Context, clientID string) (*ClientCredentialRecord, error)
}

type ClientCredentialsConfig struct {
	Store              ClientCredentialsStore
	ClientIDHeader     string
	ClientSecretHeader string
	AllowBasicAuth     bool
	HashSecret         func(raw string) (string, error)
	SessionType        string
}

type ClientCredentialsAuthenticator struct {
	cfg ClientCredentialsConfig
}

func NewClientCredentialsAuthenticator(cfg ClientCredentialsConfig) (*ClientCredentialsAuthenticator, error) {
	if cfg.Store == nil {
		return nil, errors.New("auth: client credentials store is required")
	}
	if cfg.ClientIDHeader == "" {
		cfg.ClientIDHeader = "X-Client-Id"
	}
	if cfg.ClientSecretHeader == "" {
		cfg.ClientSecretHeader = "X-Client-Secret"
	}
	if cfg.HashSecret == nil {
		cfg.HashSecret = DefaultTokenHash
	}
	if cfg.SessionType == "" {
		cfg.SessionType = "machine"
	}
	return &ClientCredentialsAuthenticator{cfg: cfg}, nil
}

func (a *ClientCredentialsAuthenticator) Method() AuthenticationMethod {
	return AuthenticationMethodApiKey
}

func (a *ClientCredentialsAuthenticator) Authenticate(c *gin.Context) (model.User, error) {
	clientID, clientSecret, present, malformed := a.extractCredentials(c)
	if malformed {
		return nil, ErrUnauthorized
	}
	if !present {
		return nil, nil
	}
	ctx := c.Request.Context()
	rec, err := a.cfg.Store.Lookup(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.SecretHash == "" {
		return nil, ErrUnauthorized
	}
	if !a.verifySecret(ctx, rec, clientSecret) {
		return nil, ErrUnauthorized
	}
	var principal Principal
	if rec.Principal != nil {
		principal = *rec.Principal
	}
	if principal.Subject == "" {
		if rec.ClientID != "" {
			principal.Subject = rec.ClientID
		} else {
			principal.Subject = clientID
		}
	}
	if principal.SessionType == "" {
		principal.SessionType = a.cfg.SessionType
	}
	WithPrincipal(c, &principal)
	if u, ok := principal.Extra.(model.User); ok && u != nil {
		return u, nil
	}
	return NewPrincipalUser(&principal), nil
}

func (a *ClientCredentialsAuthenticator) extractCredentials(c *gin.Context) (clientID, clientSecret string, present, malformed bool) {
	clientID = strings.TrimSpace(c.GetHeader(a.cfg.ClientIDHeader))
	clientSecret = strings.TrimSpace(c.GetHeader(a.cfg.ClientSecretHeader))
	basicSeen := false
	if a.cfg.AllowBasicAuth && (clientID == "" || clientSecret == "") && c.Request != nil {
		if user, pass, ok := c.Request.BasicAuth(); ok {
			basicSeen = true
			if clientID == "" {
				clientID = user
			}
			if clientSecret == "" {
				clientSecret = pass
			}
		}
	}
	if clientID == "" && clientSecret == "" {
		if basicSeen {
			return "", "", true, true
		}
		return "", "", false, false
	}
	if clientID == "" || clientSecret == "" {
		return "", "", true, true
	}
	return clientID, clientSecret, true, false
}

func (a *ClientCredentialsAuthenticator) verifySecret(ctx context.Context, rec *ClientCredentialRecord, rawSecret string) bool {
	hashedHex, err := a.cfg.HashSecret(rawSecret)
	if err != nil || hashedHex == "" {
		return false
	}
	prefixed := clientSecretSHA512Prefix + strings.ToLower(hashedHex)
	if strings.HasPrefix(rec.SecretHash, clientSecretSHA512Prefix) {
		return subtle.ConstantTimeCompare([]byte(strings.ToLower(rec.SecretHash)), []byte(prefixed)) == 1
	}
	// Never fall back to plaintext comparison for stored hex digests, which would allow pass-the-hash.
	if isHexDigest(rec.SecretHash, len(hashedHex)) {
		return subtle.ConstantTimeCompare([]byte(strings.ToLower(rec.SecretHash)), []byte(strings.ToLower(hashedHex))) == 1
	}
	if rec.LegacyPlaintextUpgrade == nil {
		return subtle.ConstantTimeCompare([]byte(rec.SecretHash), []byte(hashedHex)) == 1
	}
	if subtle.ConstantTimeCompare([]byte(rec.SecretHash), []byte(rawSecret)) == 1 {
		_ = rec.LegacyPlaintextUpgrade(ctx, prefixed)
		return true
	}
	return false
}

func isHexDigest(s string, expectedLen int) bool {
	if len(s) != expectedLen || expectedLen == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
