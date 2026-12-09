package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type stubAPITokenStore struct {
	lookupFn func(ctx context.Context, userHint, tokenHash string) (*Principal, error)
}

func (s stubAPITokenStore) Lookup(ctx context.Context, userHint, tokenHash string) (*Principal, error) {
	return s.lookupFn(ctx, userHint, tokenHash)
}

type stubClientCredStore struct {
	lookupFn func(ctx context.Context, clientID string) (*ClientCredentialRecord, error)
}

func (s stubClientCredStore) Lookup(ctx context.Context, clientID string) (*ClientCredentialRecord, error) {
	return s.lookupFn(ctx, clientID)
}

func newTestGinContext(req *http.Request) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req
	return c, w
}

func TestCredentialsAPITokenSingleAndDualHeader(t *testing.T) {
	wantHash, _ := DefaultTokenHash("pat_secret-value")
	var gotHint, gotHash string
	store := stubAPITokenStore{
		lookupFn: func(_ context.Context, userHint, tokenHash string) (*Principal, error) {
			gotHint = userHint
			gotHash = tokenHash
			if CompareTokenHash(wantHash, tokenHash) && (userHint == "" || userHint == "user-42") {
				return &Principal{Subject: "user-42", Roles: []string{"api"}}, nil
			}
			return nil, nil
		},
	}

	t.Run("single header and bearer prefix", func(t *testing.T) {
		a, err := NewAPITokenAuthenticator(APITokenConfig{
			Store:        store,
			TokenHeader:  "X-API-Key",
			BearerPrefix: "pat_",
		})
		if err != nil {
			t.Fatalf("NewAPITokenAuthenticator failed: %v", err)
		}

		// Missing headers return (nil, nil) so chain authenticators can continue.
		c, _ := newTestGinContext(httptest.NewRequest(http.MethodGet, "/", nil))
		u, err := a.Authenticate(c)
		if u != nil || err != nil {
			t.Fatalf("missing header: got (%v, %v), want (nil, nil)", u, err)
		}

		// Non-matching Bearer token (e.g. JWT) must fall through as (nil, nil).
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")
		c, _ = newTestGinContext(req)
		if u, err := a.Authenticate(c); u != nil || err != nil {
			t.Fatalf("non-matching bearer: got (%v, %v), want (nil, nil)", u, err)
		}

		// Prefix-only Bearer token is malformed and must fail closed.
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer pat_")
		c, _ = newTestGinContext(req)
		if _, err := a.Authenticate(c); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("prefix-only bearer: got %v, want ErrUnauthorized", err)
		}

		// Valid Bearer with prefix succeeds and sets api_token session type.
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer pat_secret-value")
		c, _ = newTestGinContext(req)
		u, err = a.Authenticate(c)
		if err != nil || u == nil {
			t.Fatalf("valid bearer: got (%v, %v)", u, err)
		}
		if gotHash != wantHash || gotHint != "" {
			t.Fatalf("unexpected lookup args: hint=%q hash=%q", gotHint, gotHash)
		}
		p, ok := PrincipalFromContext(c)
		if !ok || p.Subject != "user-42" || p.SessionType != "api_token" {
			t.Fatalf("unexpected principal: ok=%v p=%+v", ok, p)
		}

		// Invalid X-API-Key returns ErrUnauthorized.
		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-API-Key", "wrong-key")
		c, _ = newTestGinContext(req)
		if _, err := a.Authenticate(c); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("invalid X-API-Key: got %v, want ErrUnauthorized", err)
		}
	})

	t.Run("dual header mode", func(t *testing.T) {
		a, err := NewAPITokenAuthenticator(APITokenConfig{
			Store:       store,
			UserHeader:  "X-User-ID",
			TokenHeader: "X-API-Token",
		})
		if err != nil {
			t.Fatalf("NewAPITokenAuthenticator failed: %v", err)
		}

		// Partial dual headers must reject with ErrUnauthorized.
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-User-ID", "user-42")
		c, _ := newTestGinContext(req)
		if _, err := a.Authenticate(c); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("partial dual headers: got %v, want ErrUnauthorized", err)
		}

		req = httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-User-ID", "user-42")
		req.Header.Set("X-API-Token", "pat_secret-value")
		c, _ = newTestGinContext(req)
		u, err := a.Authenticate(c)
		if err != nil || u == nil {
			t.Fatalf("valid dual headers: got (%v, %v)", u, err)
		}
		if gotHint != "user-42" {
			t.Fatalf("expected user hint user-42, got %q", gotHint)
		}
	})
}

func TestCredentialsClientCredentialsAndLegacyUpgrade(t *testing.T) {
	rawHex, _ := DefaultTokenHash("raw-secret")
	prefixed := HashClientSecret("infra-secret")
	var upgradedTo string

	records := map[string]*ClientCredentialRecord{
		"infra-hashed": {
			ClientID:   "infra-hashed",
			SecretHash: prefixed,
			Principal:  &Principal{Subject: "infra-hashed", Roles: []string{"infra"}},
		},
		"infra-rawhex": {
			ClientID:   "infra-rawhex",
			SecretHash: rawHex,
			LegacyPlaintextUpgrade: func(_ context.Context, newHash string) error {
				upgradedTo = newHash
				return nil
			},
		},
		"infra-legacy": {
			ClientID:   "infra-legacy",
			SecretHash: "old-plaintext-secret",
			LegacyPlaintextUpgrade: func(_ context.Context, newHash string) error {
				upgradedTo = newHash
				return nil
			},
		},
	}

	a, err := NewClientCredentialsAuthenticator(ClientCredentialsConfig{
		Store: stubClientCredStore{
			lookupFn: func(_ context.Context, clientID string) (*ClientCredentialRecord, error) {
				return records[clientID], nil
			},
		},
		ClientIDHeader:     "X-MTN-Client-Id",
		ClientSecretHeader: "X-MTN-Client-Secret",
		AllowBasicAuth:     true,
	})
	if err != nil {
		t.Fatalf("NewClientCredentialsAuthenticator failed: %v", err)
	}

	// Missing credentials return (nil, nil) even when Bearer header is present.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer some-jwt")
	c, _ := newTestGinContext(req)
	if u, err := a.Authenticate(c); u != nil || err != nil {
		t.Fatalf("bearer request: got (%v, %v), want (nil, nil)", u, err)
	}

	// Prefixed sha512: secret via custom headers succeeds.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-MTN-Client-Id", "infra-hashed")
	req.Header.Set("X-MTN-Client-Secret", "infra-secret")
	c, _ = newTestGinContext(req)
	u, err := a.Authenticate(c)
	if err != nil || u == nil {
		t.Fatalf("valid hashed headers: got (%v, %v)", u, err)
	}
	p, ok := PrincipalFromContext(c)
	if !ok || p.SessionType != "machine" || p.Subject != "infra-hashed" || !p.HasRole("infra") {
		t.Fatalf("unexpected principal: ok=%v p=%+v", ok, p)
	}

	// HTTP Basic fallback succeeds for raw hex SHA-512.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("infra-rawhex", "raw-secret")
	c, _ = newTestGinContext(req)
	if u, err := a.Authenticate(c); err != nil || u == nil {
		t.Fatalf("basic auth raw hex: got (%v, %v)", u, err)
	}

	// Pass-the-hash: submitting the stored raw hex hash itself must be rejected even with LegacyPlaintextUpgrade set.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("infra-rawhex", rawHex)
	c, _ = newTestGinContext(req)
	if _, err := a.Authenticate(c); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("pass-the-hash must fail: got %v, want ErrUnauthorized", err)
	}

	// Malformed Basic header with empty user/pass must fail closed.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(":")))
	c, _ = newTestGinContext(req)
	if _, err := a.Authenticate(c); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("empty basic auth: got %v, want ErrUnauthorized", err)
	}

	// Legacy plaintext secret matches and triggers transparent upgrade hook with sha512: hash.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-MTN-Client-Id", "infra-legacy")
	req.Header.Set("X-MTN-Client-Secret", "old-plaintext-secret")
	c, _ = newTestGinContext(req)
	if u, err := a.Authenticate(c); err != nil || u == nil {
		t.Fatalf("legacy plaintext auth: got (%v, %v)", u, err)
	}
	wantUpgraded := HashClientSecret("old-plaintext-secret")
	if upgradedTo != wantUpgraded {
		t.Fatalf("expected legacy upgrade to %q, got %q", wantUpgraded, upgradedTo)
	}

	// Bad secret returns ErrUnauthorized.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-MTN-Client-Id", "infra-hashed")
	req.Header.Set("X-MTN-Client-Secret", "wrong")
	c, _ = newTestGinContext(req)
	if _, err := a.Authenticate(c); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong secret: got %v, want ErrUnauthorized", err)
	}
}

func TestCredentialsChainComposition(t *testing.T) {
	gin.SetMode(gin.TestMode)
	sm, err := NewSessionManager(SessionConfig{
		AccessSecret: []byte("0123456789abcdef0123456789abcdef"),
	})
	if err != nil {
		t.Fatalf("NewSessionManager failed: %v", err)
	}
	pair, err := sm.Issue(context.Background(), IssueParams{Subject: "jwt-user", SessionType: "browser"})
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}

	patHash, _ := DefaultTokenHash("pat_live_123")
	apiAuth, err := NewAPITokenAuthenticator(APITokenConfig{
		BearerPrefix: "pat_",
		Store: stubAPITokenStore{
			lookupFn: func(_ context.Context, _, hash string) (*Principal, error) {
				if CompareTokenHash(patHash, hash) {
					return &Principal{Subject: "pat-user"}, nil
				}
				return nil, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewAPITokenAuthenticator failed: %v", err)
	}

	clientAuth, err := NewClientCredentialsAuthenticator(ClientCredentialsConfig{
		AllowBasicAuth: true,
		Store: stubClientCredStore{
			lookupFn: func(_ context.Context, clientID string) (*ClientCredentialRecord, error) {
				if clientID == "worker-1" {
					return &ClientCredentialRecord{ClientID: "worker-1", SecretHash: HashClientSecret("worker-sec")}, nil
				}
				return nil, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("NewClientCredentialsAuthenticator failed: %v", err)
	}

	chain := NewChain(sm, apiAuth, clientAuth)
	r := gin.New()
	r.Use(chain.GinMiddleware(nil))
	r.GET("/me", RequireAuth(nil), func(c *gin.Context) {
		p, _ := PrincipalFromContext(c)
		c.JSON(http.StatusOK, gin.H{"sub": p.Subject, "st": p.SessionType})
	})

	cases := []struct {
		name       string
		headerKey  string
		headerVal  string
		wantStatus int
		wantBody   string
	}{
		{"jwt", "Authorization", "Bearer " + pair.AccessToken, http.StatusOK, `"sub":"jwt-user"`},
		{"pat", "Authorization", "Bearer pat_live_123", http.StatusOK, `"st":"api_token"`},
		{"bad pat", "Authorization", "Bearer pat_wrong", http.StatusUnauthorized, `"code":"unauthorized"`},
		{"machine basic", "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("worker-1:worker-sec")), http.StatusOK, `"st":"machine"`},
		{"no creds", "", "", http.StatusUnauthorized, `"code":"unauthorized"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/me", nil)
			if tc.headerKey != "" {
				req.Header.Set(tc.headerKey, tc.headerVal)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.wantStatus, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tc.wantBody) {
				t.Fatalf("body %q missing %q", w.Body.String(), tc.wantBody)
			}
		})
	}
}
