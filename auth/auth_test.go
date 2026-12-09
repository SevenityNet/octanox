package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/model"
	"golang.org/x/oauth2"
)

// Mock user for testing
type mockUser struct {
	id    uuid.UUID
	roles []string
}

func (m *mockUser) ID() uuid.UUID { return m.id }
func (m *mockUser) HasRole(r string) bool {
	for _, role := range m.roles {
		if role == r {
			return true
		}
	}
	return false
}

// Mock user provider
type mockUserProvider struct {
	users       map[string]*mockUser
	apiKeyUsers map[string]*mockUser
	idUsers     map[uuid.UUID]*mockUser
}

type mockOAuth2Provider struct {
	user *mockUser
}

func newMockUserProvider() *mockUserProvider {
	return &mockUserProvider{
		users:       make(map[string]*mockUser),
		apiKeyUsers: make(map[string]*mockUser),
		idUsers:     make(map[uuid.UUID]*mockUser),
	}
}

func (m *mockUserProvider) ProvideByUserPass(username, password string) (model.User, error) {
	key := username + ":" + password
	if user, ok := m.users[key]; ok {
		return user, nil
	}
	return nil, nil
}

func (m *mockUserProvider) ProvideByID(id uuid.UUID) (model.User, error) {
	if user, ok := m.idUsers[id]; ok {
		return user, nil
	}
	return nil, nil
}

func (m *mockUserProvider) ProvideByApiKey(apiKey string) (model.User, error) {
	if user, ok := m.apiKeyUsers[apiKey]; ok {
		return user, nil
	}
	return nil, nil
}

func (m *mockUserProvider) addUser(username, password string, user *mockUser) {
	m.users[username+":"+password] = user
	m.idUsers[user.id] = user
}

func (m *mockUserProvider) addApiKeyUser(apiKey string, user *mockUser) {
	m.apiKeyUsers[apiKey] = user
	m.idUsers[user.id] = user
}

func (m *mockOAuth2Provider) ProvideForLogin(string) (model.User, error) {
	return m.user, nil
}

func (m *mockOAuth2Provider) ProvideByID(id uuid.UUID) (model.User, error) {
	if m.user != nil && m.user.id == id {
		return m.user, nil
	}
	return nil, nil
}

func init() {
	gin.SetMode(gin.TestMode)
}

// --- BearerAuthenticator Tests ---

func TestBearerAuthenticator_Authenticate_NoHeader(t *testing.T) {
	provider := newMockUserProvider()
	auth := NewBearerAuthenticator(provider, "secret")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user != nil {
		t.Error("expected nil user when no auth header")
	}
}

func TestBearerAuthenticator_Authenticate_InvalidHeader(t *testing.T) {
	provider := newMockUserProvider()
	auth := NewBearerAuthenticator(provider, "secret")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("Authorization", "Basic dXNlcjpwYXNz")

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user != nil {
		t.Error("expected nil user for non-Bearer auth")
	}
}

func TestBearerAuthenticator_Authenticate_ValidToken(t *testing.T) {
	provider := newMockUserProvider()
	testUser := &mockUser{id: uuid.New(), roles: []string{"user"}}
	provider.addUser("test", "pass", testUser)

	auth := NewBearerAuthenticator(provider, "secret")

	// Create a valid token
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": sessionJWTIssuer,
		"aud": sessionJWTAudience,
		"sub": testUser.id.String(),
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	})
	tokenString, _ := token.SignedString([]byte("secret"))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("Authorization", "Bearer "+tokenString)

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("expected user, got nil")
	}
	if user.ID() != testUser.id {
		t.Errorf("expected user ID %s, got %s", testUser.id, user.ID())
	}
}

// --- BasicAuthenticator Tests ---

func TestBasicAuthenticator_Authenticate_NoHeader(t *testing.T) {
	provider := newMockUserProvider()
	auth := NewBasicAuthenticator(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user != nil {
		t.Error("expected nil user when no auth header")
	}
}

func TestBasicAuthenticator_Authenticate_ValidCredentials(t *testing.T) {
	provider := newMockUserProvider()
	testUser := &mockUser{id: uuid.New(), roles: []string{"user"}}
	provider.addUser("testuser", "testpass", testUser)

	auth := NewBasicAuthenticator(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.SetBasicAuth("testuser", "testpass")

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("expected user, got nil")
	}
	if user.ID() != testUser.id {
		t.Errorf("expected user ID %s, got %s", testUser.id, user.ID())
	}
}

func TestBasicAuthenticator_Authenticate_InvalidCredentials(t *testing.T) {
	provider := newMockUserProvider()
	auth := NewBasicAuthenticator(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.SetBasicAuth("wrong", "creds")

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user != nil {
		t.Error("expected nil user for invalid credentials")
	}
}

// --- ApiKeyAuthenticator Tests ---

func TestApiKeyAuthenticator_Authenticate_NoHeader(t *testing.T) {
	provider := newMockUserProvider()
	auth := NewApiKeyAuthenticator(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user != nil {
		t.Error("expected nil user when no API key header")
	}
}

func TestApiKeyAuthenticator_Authenticate_ValidKey(t *testing.T) {
	provider := newMockUserProvider()
	testUser := &mockUser{id: uuid.New(), roles: []string{"api"}}
	provider.addApiKeyUser("test-api-key-123", testUser)

	auth := NewApiKeyAuthenticator(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-API-Key", "test-api-key-123")

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user == nil {
		t.Fatal("expected user, got nil")
	}
	if user.ID() != testUser.id {
		t.Errorf("expected user ID %s, got %s", testUser.id, user.ID())
	}
}

func TestApiKeyAuthenticator_Authenticate_InvalidKey(t *testing.T) {
	provider := newMockUserProvider()
	auth := NewApiKeyAuthenticator(provider)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-API-Key", "invalid-key")

	user, err := auth.Authenticate(c)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if user != nil {
		t.Error("expected nil user for invalid API key")
	}
}

// --- MemoryStateStore Tests ---

func TestMemoryStateStore_SetAndPop(t *testing.T) {
	store := NewMemoryStateStore()
	ctx := context.Background()

	if err := store.Set(ctx, "key1", "value1", 5*time.Second); err != nil {
		t.Fatalf("Set failed: %v", err)
	}

	val, err := store.Pop(ctx, "key1")
	if err != nil {
		t.Fatalf("Pop failed: %v", err)
	}
	if val != "value1" {
		t.Errorf("expected value1, got %s", val)
	}

	// Should be removed after Pop
	val, err = store.Pop(ctx, "key1")
	if err != nil {
		t.Fatalf("Pop failed: %v", err)
	}
	if val != "" {
		t.Errorf("expected empty string after second Pop, got %s", val)
	}
}

func TestMemoryStateStore_PopNonexistent(t *testing.T) {
	store := NewMemoryStateStore()
	ctx := context.Background()

	val, err := store.Pop(ctx, "nonexistent")
	if err != nil {
		t.Fatalf("Pop failed: %v", err)
	}
	if val != "" {
		t.Errorf("expected empty string for nonexistent key, got %s", val)
	}
}

func TestOAuth2BearerAuthenticator_LoginRedirectsWhenStateStoreFails(t *testing.T) {
	auth := NewOAuth2BearerAuthenticator(OAuth2Config{
		Provider:             &mockOAuth2Provider{user: &mockUser{id: uuid.New()}},
		Endpoint:             oauth2.Endpoint{AuthURL: "https://idp.example.com/auth", TokenURL: "https://idp.example.com/token"},
		ClientID:             "client-id",
		ClientSecret:         "client-secret",
		Domain:               "https://api.example.com",
		BasePath:             "/auth",
		LoginSuccessRedirect: "https://app.example.com/login-success",
		Secret:               "secret",
	})
	auth.SetStateStore(NewFuncStateStore(
		func(context.Context, string, string, time.Duration) error {
			return context.DeadlineExceeded
		},
		func(context.Context, string) (string, error) {
			return "", nil
		},
	))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/auth/login", nil)

	auth.login(c)

	if w.Code != http.StatusFound {
		t.Fatalf("expected redirect status, got %d", w.Code)
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "https://app.example.com/login-success") {
		t.Fatalf("expected redirect to frontend error URL, got %s", location)
	}
	if !strings.Contains(location, "error=state_store_failed") {
		t.Fatalf("expected state store error in redirect, got %s", location)
	}
}

// --- PKCE Tests ---

func TestGeneratePKCE(t *testing.T) {
	verifier, challenge := GeneratePKCE()

	if len(verifier) == 0 {
		t.Error("expected non-empty verifier")
	}

	if len(challenge) == 0 {
		t.Error("expected non-empty challenge")
	}

	// Verify S256 challenge is correct
	sum := sha256.Sum256([]byte(verifier))
	expectedChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if challenge != expectedChallenge {
		t.Errorf("challenge mismatch: expected %s, got %s", expectedChallenge, challenge)
	}
}

func TestGenerateNonce(t *testing.T) {
	nonce := GenerateNonce()

	if len(nonce) == 0 {
		t.Error("expected non-empty nonce")
	}

	// Should be base64url encoded
	if strings.ContainsAny(nonce, "+/=") {
		t.Error("nonce should be base64url encoded (no +, /, =)")
	}
}

func newMockOIDCServer(t *testing.T) (*httptest.Server, *rsa.PrivateKey) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   server.URL,
			"jwks_uri": server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		n := base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{
				{"kty": "RSA", "kid": "test-key-id", "use": "sig", "alg": "RS256", "n": n, "e": e},
			},
		})
	})

	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, privateKey
}

func signMockIDToken(t *testing.T, key *rsa.PrivateKey, issuer, nonce string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss":   issuer,
		"aud":   "test-client-id",
		"sub":   "user123",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Unix(),
		"nonce": nonce,
	})
	token.Header["kid"] = "test-key-id"
	tokenString, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}
	return tokenString
}

func TestValidateIDTokenWithIssuer_MockServer(t *testing.T) {
	server, privateKey := newMockOIDCServer(t)
	tokenString := signMockIDToken(t, privateKey, server.URL, "test-nonce")

	if err := ValidateIDTokenWithIssuer(tokenString, server.URL, "test-client-id", "test-nonce"); err != nil {
		t.Errorf("expected valid token, got error: %v", err)
	}
}

func TestValidateIDTokenWithIssuer_InvalidNonce(t *testing.T) {
	server, privateKey := newMockOIDCServer(t)
	tokenString := signMockIDToken(t, privateKey, server.URL, "wrong-nonce")

	err := ValidateIDTokenWithIssuer(tokenString, server.URL, "test-client-id", "expected-nonce")
	if err == nil {
		t.Error("expected error for nonce mismatch")
	}
	if !strings.Contains(err.Error(), "nonce") {
		t.Errorf("expected nonce error, got: %v", err)
	}
}

func TestSessionJWT_StrictValidation(t *testing.T) {
	user := &mockUser{id: uuid.New()}
	bearerProv := newMockUserProvider()
	bearerProv.addUser("u", "p", user)
	bearer := NewBearerAuthenticator(bearerProv, "super-secret-key-32-bytes-minimum")
	oauth := NewOAuth2BearerAuthenticator(OAuth2Config{
		Provider: &mockOAuth2Provider{user: user},
		Secret:   "super-secret-key-32-bytes-minimum",
	})

	sign := func(method jwt.SigningMethod, claims jwt.MapClaims) string {
		t.Helper()
		s, err := jwt.NewWithClaims(method, claims).SignedString([]byte("super-secret-key-32-bytes-minimum"))
		if err != nil {
			t.Fatalf("sign failed: %v", err)
		}
		return s
	}

	exp := time.Now().Add(time.Hour).Unix()
	cases := []struct {
		name  string
		token string
	}{
		{"HS384 rejected", sign(jwt.SigningMethodHS384, jwt.MapClaims{"iss": sessionJWTIssuer, "aud": sessionJWTAudience, "sub": user.id.String(), "exp": exp})},
		{"wrong iss", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "other-issuer", "aud": sessionJWTAudience, "sub": user.id.String(), "exp": exp})},
		{"missing iss", sign(jwt.SigningMethodHS256, jwt.MapClaims{"aud": sessionJWTAudience, "sub": user.id.String(), "exp": exp})},
		{"wrong aud", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": sessionJWTIssuer, "aud": "other-aud", "sub": user.id.String(), "exp": exp})},
		{"missing aud", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": sessionJWTIssuer, "sub": user.id.String(), "exp": exp})},
		{"missing exp", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": sessionJWTIssuer, "aud": sessionJWTAudience, "sub": user.id.String()})},
		{"non-string sub no panic", sign(jwt.SigningMethodHS256, jwt.MapClaims{"iss": sessionJWTIssuer, "aud": sessionJWTAudience, "sub": 12345, "exp": exp})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bearer.extractToken(tc.token); got != nil {
				t.Errorf("bearer accepted invalid token (%s): %v", tc.name, got)
			}
			if got, _ := oauth.extractToken(tc.token); got != nil {
				t.Errorf("oauth2 accepted invalid token (%s): %v", tc.name, got)
			}
		})
	}
}

func fixedBigIntBytes(v *big.Int, size int) []byte {
	b := make([]byte, size)
	v.FillBytes(b)
	return b
}

func newMultiAlgOIDCServer(t *testing.T, keysFn func() []map[string]any, cacheControl string, status int, overrideIssuer string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var jwksHits atomic.Int32
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss := server.URL
		if overrideIssuer != "" {
			iss = overrideIssuer
		}
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   iss,
			"jwks_uri": server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		jwksHits.Add(1)
		if status != 0 && status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"upstream"}`))
			return
		}
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keysFn()})
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, &jwksHits
}

func TestValidateIDToken_MultiAlgAndSecurityRejections(t *testing.T) {
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa1024 generate: %v", err)
	}
	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ec384 generate: %v", err)
	}
	ec521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("ec521 generate: %v", err)
	}
	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa44 generate: %v", err)
	}
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa65 generate: %v", err)
	}
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("mldsa87 generate: %v", err)
	}

	b64 := base64.RawURLEncoding.EncodeToString
	keys := []map[string]any{
		{"kty": "RSA", "kid": "rsa-3072", "use": "sig", "alg": "RS256", "n": b64(rsa3072.N.Bytes()), "e": b64(big.NewInt(int64(rsa3072.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-ps256", "use": "sig", "alg": "PS256", "n": b64(rsa3072.N.Bytes()), "e": b64(big.NewInt(int64(rsa3072.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-enc-only", "use": "enc", "alg": "RS256", "n": b64(rsa3072.N.Bytes()), "e": b64(big.NewInt(int64(rsa3072.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-bad-ops", "use": "sig", "key_ops": []string{"encrypt"}, "alg": "RS256", "n": b64(rsa3072.N.Bytes()), "e": b64(big.NewInt(int64(rsa3072.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-empty-ops", "use": "sig", "key_ops": []string{}, "alg": "RS256", "n": b64(rsa3072.N.Bytes()), "e": b64(big.NewInt(int64(rsa3072.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-no-alg", "use": "sig", "n": b64(rsa3072.N.Bytes()), "e": b64(big.NewInt(int64(rsa3072.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-1024", "use": "sig", "alg": "RS256", "n": b64(rsa1024.N.Bytes()), "e": b64(big.NewInt(int64(rsa1024.E)).Bytes())},
		{"kty": "RSA", "kid": "rsa-huge-e", "use": "sig", "alg": "RS256", "n": b64(rsa3072.N.Bytes()), "e": b64([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9})},
		{"kty": "EC", "kid": "ec-384", "use": "sig", "alg": "ES384", "crv": "P-384", "x": b64(fixedBigIntBytes(ec384.X, 48)), "y": b64(fixedBigIntBytes(ec384.Y, 48))},
		{"kty": "EC", "kid": "ec-521", "use": "sig", "alg": "ES512", "crv": "P-521", "x": b64(fixedBigIntBytes(ec521.X, 66)), "y": b64(fixedBigIntBytes(ec521.Y, 66))},
		{"kty": "EC", "kid": "ec-off-curve", "use": "sig", "alg": "ES384", "crv": "P-384", "x": b64(make([]byte, 48)), "y": b64(make([]byte, 48))},
		{"kty": "AKP", "kid": "mldsa-44", "use": "sig", "alg": "ML-DSA-44", "pub": b64(mldsa44.PublicKey().Bytes())},
		{"kty": "AKP", "kid": "mldsa-65", "use": "sig", "alg": "ML-DSA-65", "pub": b64(mldsa65.PublicKey().Bytes())},
		{"kty": "AKP", "kid": "mldsa-87", "use": "sig", "alg": "ML-DSA-87", "pub": b64(mldsa87.PublicKey().Bytes())},
		{"kty": "AKP", "kid": "mldsa-leaked-priv", "use": "sig", "alg": "ML-DSA-65", "pub": b64(mldsa65.PublicKey().Bytes()), "priv": b64(mldsa65.Bytes())},
	}

	server, _ := newMultiAlgOIDCServer(t, func() []map[string]any { return keys }, "max-age=300", http.StatusOK, "")

	signID := func(method jwt.SigningMethod, key any, kid string, withExp bool) string {
		t.Helper()
		claims := jwt.MapClaims{"iss": server.URL, "aud": "cid", "sub": "user-1", "nonce": "n1"}
		if withExp {
			claims["exp"] = time.Now().Add(time.Hour).Unix()
		}
		tok := jwt.NewWithClaims(method, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatalf("sign %s failed: %v", kid, err)
		}
		return s
	}

	validCases := []struct {
		name  string
		token string
	}{
		{"RSA-3072 RS256", signID(jwt.SigningMethodRS256, rsa3072, "rsa-3072", true)},
		{"RSA-3072 PS256", signID(jwt.SigningMethodPS256, rsa3072, "rsa-ps256", true)},
		{"EC P-384 ES384", signID(jwt.SigningMethodES384, ec384, "ec-384", true)},
		{"EC P-521 ES512", signID(jwt.SigningMethodES512, ec521, "ec-521", true)},
		{"ML-DSA-44 AKP", signID(SigningMethodMLDSA44, mldsa44, "mldsa-44", true)},
		{"ML-DSA-65 AKP", signID(SigningMethodMLDSA65, mldsa65, "mldsa-65", true)},
		{"ML-DSA-87 AKP", signID(SigningMethodMLDSA87, mldsa87, "mldsa-87", true)},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			if err := ValidateIDTokenWithIssuer(tc.token, server.URL, "cid", "n1"); err != nil {
				t.Fatalf("expected valid token for %s, got: %v", tc.name, err)
			}
		})
	}

	invalidCases := []struct {
		name  string
		token string
	}{
		{"enc use skipped", signID(jwt.SigningMethodRS256, rsa3072, "rsa-enc-only", true)},
		{"bad key_ops skipped", signID(jwt.SigningMethodRS256, rsa3072, "rsa-bad-ops", true)},
		{"empty key_ops skipped", signID(jwt.SigningMethodRS256, rsa3072, "rsa-empty-ops", true)},
		{"alg-less RSA rejects PS256", signID(jwt.SigningMethodPS256, rsa3072, "rsa-no-alg", true)},
		{"AKP with priv rejected", signID(SigningMethodMLDSA65, mldsa65, "mldsa-leaked-priv", true)},
		{"weak RSA-1024 rejected", signID(jwt.SigningMethodRS256, rsa1024, "rsa-1024", true)},
		{"oversize RSA exponent skipped", signID(jwt.SigningMethodRS256, rsa3072, "rsa-huge-e", true)},
		{"off-curve EC rejected", signID(jwt.SigningMethodES384, ec384, "ec-off-curve", true)},
		{"alg mismatch RSA vs PS256", signID(jwt.SigningMethodPS256, rsa3072, "rsa-3072", true)},
		{"alg mismatch ML-DSA-44 vs 65", signID(SigningMethodMLDSA44, mldsa44, "mldsa-65", true)},
		{"HS256 rejected for OIDC", signID(jwt.SigningMethodHS256, []byte("secret"), "rsa-3072", true)},
		{"missing exp rejected", signID(SigningMethodMLDSA65, mldsa65, "mldsa-65", false)},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if err := ValidateIDTokenWithIssuer(tc.token, server.URL, "cid", "n1"); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	t.Run("discovery issuer mismatch rejected", func(t *testing.T) {
		badSrv, _ := newMultiAlgOIDCServer(t, func() []map[string]any { return keys }, "", http.StatusOK, "https://evil.example.com")
		if err := ValidateIDTokenWithIssuer(validCases[0].token, badSrv.URL, "cid", "n1"); err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
			t.Fatalf("expected issuer mismatch error, got: %v", err)
		}
	})

	t.Run("http 500 jwks rejected", func(t *testing.T) {
		errSrv, _ := newMultiAlgOIDCServer(t, func() []map[string]any { return keys }, "", http.StatusInternalServerError, "")
		if err := ValidateIDTokenWithIssuer(validCases[0].token, errSrv.URL, "cid", "n1"); err == nil || !strings.Contains(err.Error(), "status 500") {
			t.Fatalf("expected status 500 error, got: %v", err)
		}
	})

	t.Run("zero-value ML-DSA keys return error without panic", func(t *testing.T) {
		if _, err := SigningMethodMLDSA65.Sign("msg", &mldsa.PrivateKey{}); err == nil {
			t.Fatal("expected error signing with zero PrivateKey")
		}
		if err := SigningMethodMLDSA65.Verify("msg", []byte("sig"), &mldsa.PublicKey{}); err == nil {
			t.Fatal("expected error verifying with zero PublicKey")
		}
	})
}

func TestOIDCCache_HitCooldownAndRotation(t *testing.T) {
	k1, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa65 k1: %v", err)
	}
	k2, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa65 k2: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString

	var rotated atomic.Bool
	server, hits := newMultiAlgOIDCServer(t, func() []map[string]any {
		out := []map[string]any{
			{"kty": "AKP", "kid": "k1", "use": "sig", "alg": "ML-DSA-65", "pub": b64(k1.PublicKey().Bytes())},
		}
		if rotated.Load() {
			out = append(out, map[string]any{"kty": "AKP", "kid": "k2", "use": "sig", "alg": "ML-DSA-65", "pub": b64(k2.PublicKey().Bytes())})
		}
		return out
	}, "public, max-age=3600", http.StatusOK, "")

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cache := newOIDCCache()
	cache.now = func() time.Time { return now }

	sign := func(sk *mldsa.PrivateKey, kid string) string {
		tok := jwt.NewWithClaims(SigningMethodMLDSA65, jwt.MapClaims{
			"iss": server.URL, "aud": "cid", "sub": "u", "exp": time.Now().Add(time.Hour).Unix(),
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(sk)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return s
	}

	tok1 := sign(k1, "k1")
	tok2 := sign(k2, "k2")

	// First call fetches JWKS; second call within TTL hits cache.
	if _, err := validateIDTokenWithIssuerCached(context.Background(), boundedHTTPClient(nil, 0), cache, tok1, server.URL, "cid", "", nil); err != nil {
		t.Fatalf("first validate: %v", err)
	}
	if _, err := validateIDTokenWithIssuerCached(context.Background(), boundedHTTPClient(nil, 0), cache, tok1, server.URL, "cid", "", nil); err != nil {
		t.Fatalf("cached validate: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS fetch, got %d", got)
	}

	// Unknown kid inside cooldown must not trigger a refresh storm.
	rotated.Store(true)
	now = now.Add(5 * time.Second)
	if _, err := validateIDTokenWithIssuerCached(context.Background(), boundedHTTPClient(nil, 0), cache, tok2, server.URL, "cid", "", nil); err == nil {
		t.Fatal("expected unknown kid during cooldown")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected no refresh during cooldown, got %d fetches", got)
	}

	// Unknown kid past cooldown refreshes once and validates the rotated key.
	now = now.Add(6 * time.Second)
	if _, err := validateIDTokenWithIssuerCached(context.Background(), boundedHTTPClient(nil, 0), cache, tok2, server.URL, "cid", "", nil); err != nil {
		t.Fatalf("expected rotated key validation after cooldown, got: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected 2 JWKS fetches after rotation refresh, got %d", got)
	}

	// TTL clamped to oidcMaxCacheTTL (15m) even though server advertised max-age=3600.
	now = now.Add(oidcMaxCacheTTL + time.Second)
	if _, err := validateIDTokenWithIssuerCached(context.Background(), boundedHTTPClient(nil, 0), cache, tok2, server.URL, "cid", "", nil); err != nil {
		t.Fatalf("post-expiry validate: %v", err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected 3 JWKS fetches after 15m cap, got %d", got)
	}
}

func TestParseCacheTTL(t *testing.T) {
	hdr := func(v string) http.Header {
		h := http.Header{}
		if v != "" {
			h.Set("Cache-Control", v)
		}
		return h
	}
	cases := []struct {
		name string
		h    http.Header
		want time.Duration
	}{
		{"default", hdr(""), oidcDefaultCacheTTL},
		{"no-store", hdr("no-store, max-age=300"), 0},
		{"no-cache", hdr("no-cache"), 0},
		{"zero", hdr("max-age=0"), 0},
		{"clamped min", hdr("max-age=15"), oidcMinCacheTTL},
		{"in range", hdr("public, max-age=300"), 5 * time.Minute},
		{"clamped max", hdr("public, max-age=86400"), oidcMaxCacheTTL},
	}
	for _, tc := range cases {
		if got := parseCacheTTL(tc.h); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
