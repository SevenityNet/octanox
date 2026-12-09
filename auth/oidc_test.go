package auth

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/oauth2"
)

func TestOIDC_AllowedAlgsPinning(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa65 generate: %v", err)
	}

	b64 := base64.RawURLEncoding.EncodeToString
	var currentIDToken string
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   server.URL,
			"jwks_uri": server.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256", "n": b64(rsaKey.N.Bytes()), "e": b64(big.NewInt(int64(rsaKey.E)).Bytes())},
				{"kty": "AKP", "kid": "mldsa-1", "use": "sig", "alg": "ML-DSA-65", "pub": b64(mldsaKey.PublicKey().Bytes())},
			},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "acc",
			"token_type":   "Bearer",
			"id_token":     currentIDToken,
		})
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)

	signID := func(method jwt.SigningMethod, key any, kid string) string {
		t.Helper()
		tok := jwt.NewWithClaims(method, jwt.MapClaims{
			"iss":   server.URL,
			"aud":   "cid",
			"sub":   "user-1",
			"nonce": "n1",
			"exp":   time.Now().Add(time.Hour).Unix(),
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatalf("sign %s: %v", kid, err)
		}
		return s
	}

	mldsaTok := signID(SigningMethodMLDSA65, mldsaKey, "mldsa-1")
	rsaTok := signID(jwt.SigningMethodRS256, rsaKey, "rsa-1")

	user := &mockUser{id: uuid.New(), roles: []string{"user"}}
	a := NewOAuth2BearerAuthenticator(OAuth2Config{
		Provider:             &mockOAuth2Provider{user: user},
		Endpoint:             oauth2.Endpoint{AuthURL: server.URL, TokenURL: server.URL + "/token"},
		ClientID:             "cid",
		Secret:               "super-secret-key-32-bytes-minimum",
		LoginSuccessRedirect: "https://app.example/done",
	}).EnableOIDCValidation(server.URL).SetAllowedOIDCAlgs([]string{SigningMethodMLDSA65.Alg()})

	runCallback := func(state, idTok string) string {
		t.Helper()
		currentIDToken = idTok
		ctx := context.Background()
		_ = a.stateStore.Set(ctx, "s:"+state, "1", time.Minute)
		_ = a.stateStore.Set(ctx, "p:"+state, "v", time.Minute)
		_ = a.stateStore.Set(ctx, "n:"+state, "n1", time.Minute)
		c := callbackRequest(state, nil)
		a.callback(c)
		return c.Writer.Header().Get("Location")
	}

	if loc := runCallback("st-mldsa", mldsaTok); !strings.Contains(loc, "token=") {
		t.Fatalf("expected ML-DSA-65 token accepted under ML-DSA-65 pin, got %q", loc)
	}
	if loc := runCallback("st-rsa", rsaTok); !strings.Contains(loc, "error=invalid_id_token") {
		t.Fatalf("expected RS256 token rejected under ML-DSA-65 pin, got %q", loc)
	}

	// Pinning only invalid algorithms must fail closed instead of falling back to defaults.
	a.SetAllowedOIDCAlgs([]string{"HS256", "none", "unknown"})
	if loc := runCallback("st-invalid-pin", mldsaTok); !strings.Contains(loc, "error=invalid_id_token") {
		t.Fatalf("expected invalid-only pin to fail closed, got %q", loc)
	}

	// Clearing the pin restores backward-compatible multi-algorithm validation.
	a.SetAllowedOIDCAlgs(nil)
	if loc := runCallback("st-default-rsa", rsaTok); !strings.Contains(loc, "token=") {
		t.Fatalf("expected RS256 accepted when pin cleared, got %q", loc)
	}
}
