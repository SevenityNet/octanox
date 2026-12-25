package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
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

type externalIssuer struct {
	*httptest.Server
	issuer, jwksURI, cacheControl string
	keys                          []map[string]any
	hits                          int
}

func newExternalIssuer(t *testing.T, keys ...map[string]any) *externalIssuer {
	t.Helper()
	e := &externalIssuer{keys: keys, cacheControl: "no-store"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", e.cacheControl)
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": e.issuer, "jwks_uri": e.jwksURI})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		e.hits++
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": e.keys})
	})
	e.Server = httptest.NewTLSServer(mux)
	t.Cleanup(e.Close)
	e.issuer, e.jwksURI = e.URL, e.URL+"/jwks"
	return e
}

func (e *externalIssuer) sign(t *testing.T, method jwt.SigningMethod, key any, kid string, change jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{"iss": e.URL, "aud": "cid", "sub": "user-1", "nonce": "n1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	maps.Copy(claims, change)
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	tok := jwt.NewWithClaims(method, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func rsaJWK(kid string, key *rsa.PrivateKey, extra map[string]any) map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	jwk := map[string]any{"kty": "RSA", "kid": kid, "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}
	maps.Copy(jwk, extra)
	return jwk
}

func TestValidateExternalIDToken(t *testing.T) {
	k1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	k2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ec generate: %v", err)
	}
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("ec encode: %v", err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	ecJWK := map[string]any{"kty": "EC", "kid": "ec", "crv": "P-256", "x": b64(point[1:33]), "y": b64(point[33:])}
	enc := map[string]any{"use": "enc"}
	rs256 := jwt.SigningMethodRS256

	keyCases := []struct {
		name   string
		keys   []map[string]any
		method jwt.SigningMethod
		key    any
		kid    string
		want   error
	}{
		{"RSA key without alg accepts RS512", []map[string]any{rsaJWK("a", k1, nil)}, jwt.SigningMethodRS512, k1, "a", nil},
		{"RSA key without alg accepts PS256", []map[string]any{rsaJWK("a", k1, nil)}, jwt.SigningMethodPS256, k1, "a", nil},
		{"RSA key with alg stays pinned", []map[string]any{rsaJWK("a", k1, map[string]any{"alg": "RS256"})}, jwt.SigningMethodPS256, k1, "a", ErrIDTokenSignature},
		{"no kid with one fitting key", []map[string]any{rsaJWK("e", k2, enc), rsaJWK("a", k1, nil), ecJWK}, rs256, k1, "", nil},
		{"no kid on either side", []map[string]any{rsaJWK("", k1, nil)}, rs256, k1, "", nil},
		{"no kid with two fitting keys", []map[string]any{rsaJWK("", k1, nil), rsaJWK("", k2, nil)}, rs256, k1, "", ErrIDTokenSignature},
		{"no kid with only an encryption key", []map[string]any{rsaJWK("e", k1, enc)}, rs256, k1, "", ErrIDTokenSignature},
		{"kid of an encryption key", []map[string]any{rsaJWK("e", k1, enc)}, rs256, k1, "e", ErrIDTokenSignature},
		{"kid shared by two key types", []map[string]any{ecJWK, rsaJWK("ec", k1, nil)}, rs256, k1, "ec", nil},
		{"kid shared by two fitting keys", []map[string]any{rsaJWK("a", k1, nil), rsaJWK("a", k2, nil)}, rs256, k1, "a", ErrIDTokenSignature},
		{"unknown kid", []map[string]any{rsaJWK("a", k1, nil)}, rs256, k1, "b", ErrIDTokenSignature},
		{"foreign signature", []map[string]any{rsaJWK("a", k1, nil)}, rs256, k2, "a", ErrIDTokenSignature},
		{"unsigned token", []map[string]any{rsaJWK("a", k1, nil)}, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "a", ErrIDTokenSignature},
		{"too many keys", slices.Repeat([]map[string]any{rsaJWK("a", k1, nil)}, oidcMaxExternalKeys+1), rs256, k1, "a", ErrOIDCIssuer},
	}
	for _, tc := range keyCases {
		t.Run("keys/"+tc.name, func(t *testing.T) {
			e := newExternalIssuer(t, tc.keys...)
			claims, err := ValidateExternalIDToken(t.Context(), e.Client(), e.sign(t, tc.method, tc.key, tc.kid, nil), e.URL, "cid", "n1")
			if !errors.Is(err, tc.want) || tc.want == nil && claims["sub"] != "user-1" {
				t.Fatalf("want %v, got claims %v, error %v (%v)", tc.want, claims, err, errors.Unwrap(err))
			}
		})
	}

	claimCases := []struct {
		name   string
		change jwt.MapClaims
		want   error
	}{
		{"several audiences with azp", jwt.MapClaims{"aud": []string{"other", "cid"}, "azp": "cid"}, nil},
		{"several audiences without azp", jwt.MapClaims{"aud": []string{"other", "cid"}}, ErrIDTokenClaim},
		{"foreign azp", jwt.MapClaims{"azp": "other"}, ErrIDTokenAudience},
		{"non-string azp", jwt.MapClaims{"azp": []string{"cid"}}, ErrIDTokenAudience},
		{"foreign audience", jwt.MapClaims{"aud": "other"}, ErrIDTokenAudience},
		{"missing audience", jwt.MapClaims{"aud": nil}, ErrIDTokenClaim},
		{"foreign issuer", jwt.MapClaims{"iss": "https://victim.example.com"}, ErrIDTokenClaim},
		{"expired", jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}, ErrIDTokenExpired},
		{"missing exp", jwt.MapClaims{"exp": nil}, ErrIDTokenClaim},
		{"missing iat", jwt.MapClaims{"iat": nil}, ErrIDTokenClaim},
		{"non-numeric iat", jwt.MapClaims{"iat": "now"}, ErrIDTokenClaim},
		{"future iat", jwt.MapClaims{"iat": time.Now().Add(time.Hour).Unix()}, ErrIDTokenClaim},
		{"foreign nonce", jwt.MapClaims{"nonce": "n2"}, ErrIDTokenNonce},
		{"missing nonce", jwt.MapClaims{"nonce": nil}, ErrIDTokenClaim},
		{"longest sub", jwt.MapClaims{"sub": strings.Repeat("s", 255)}, nil},
		{"too long sub", jwt.MapClaims{"sub": strings.Repeat("s", 256)}, ErrIDTokenClaim},
		{"empty sub", jwt.MapClaims{"sub": ""}, ErrIDTokenClaim},
		{"missing sub", jwt.MapClaims{"sub": nil}, ErrIDTokenClaim},
		{"non-string sub", jwt.MapClaims{"sub": 42}, ErrIDTokenClaim},
	}
	e := newExternalIssuer(t, rsaJWK("a", k1, nil))
	for _, tc := range claimCases {
		t.Run("claims/"+tc.name, func(t *testing.T) {
			_, err := ValidateExternalIDToken(t.Context(), e.Client(), e.sign(t, rs256, k1, "a", tc.change), e.URL, "cid", "n1")
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v (%v)", tc.want, err, errors.Unwrap(err))
			}
		})
	}

	issuerCases := map[string]func(*externalIssuer){
		"plain http keys": func(e *externalIssuer) {
			plain := httptest.NewServer(e.Config.Handler)
			t.Cleanup(plain.Close)
			e.jwksURI = plain.URL + "/jwks"
		},
		"foreign discovery": func(e *externalIssuer) { e.issuer = "https://victim.example.com" },
		"trailing slash":    func(e *externalIssuer) { e.issuer += "/" },
		"unreachable":       func(e *externalIssuer) { e.Close() },
	}
	for name, change := range issuerCases {
		t.Run("issuer/"+name, func(t *testing.T) {
			e := newExternalIssuer(t, rsaJWK("a", k1, nil))
			tok := e.sign(t, rs256, k1, "a", nil)
			change(e)
			if _, err := ValidateExternalIDToken(t.Context(), e.Client(), tok, e.URL, "cid", "n1"); !errors.Is(err, ErrOIDCIssuer) || e.hits != 0 {
				t.Fatalf("want %v without a key request, got %v (%v), %d requests", ErrOIDCIssuer, err, errors.Unwrap(err), e.hits)
			}
		})
	}

	t.Run("missing client, client ID or nonce", func(t *testing.T) {
		for _, args := range []struct {
			client          *http.Client
			clientID, nonce string
			change          jwt.MapClaims
		}{
			{nil, "cid", "n1", nil},
			{e.Client(), "", "n1", jwt.MapClaims{"aud": []string{"", "cid"}, "azp": ""}},
			{e.Client(), "cid", "", nil},
		} {
			tok := e.sign(t, rs256, k1, "a", args.change)
			if _, err := ValidateExternalIDToken(t.Context(), args.client, tok, e.URL, args.clientID, args.nonce); err == nil {
				t.Fatalf("accepted client %v, client ID %q, nonce %q", args.client != nil, args.clientID, args.nonce)
			}
		}
	})

	t.Run("oversized RSA modulus", func(t *testing.T) {
		n := b64(append([]byte{0x80}, make([]byte, oidcMaxExternalRSAModulusBits/8)...))
		if _, ok := parseJWK(jwkKey{Kty: "RSA", N: n, E: "AQAB"}, true); ok {
			t.Fatal("oversized modulus accepted")
		}
	})

	t.Run("existing API still refuses a missing kid", func(t *testing.T) {
		if _, err := validateIDTokenWithIssuer(t.Context(), e.Client(), e.sign(t, rs256, k1, "", nil), e.URL, "cid", "n1", nil); err == nil {
			t.Fatal("accepted a token without kid")
		}
	})

	t.Run("rotation without kid", func(t *testing.T) {
		e := newExternalIssuer(t, rsaJWK("", k1, nil))
		e.cacheControl = "max-age=300"
		now := time.Now()
		cache := newExternalOIDCCache()
		cache.now = func() time.Time { return now }
		validate := func(key *rsa.PrivateKey) error {
			_, err := validateIDTokenWithIssuerCached(t.Context(), e.Client(), cache, e.sign(t, rs256, key, "", nil), e.URL, "cid", "n1", nil)
			return err
		}
		if err := validate(k1); err != nil {
			t.Fatalf("first key: %v", err)
		}
		e.keys = []map[string]any{rsaJWK("", k2, nil)}
		if err := validate(k2); err == nil || e.hits != 1 {
			t.Fatalf("want a refusal without a request during the cooldown, got %v after %d requests", err, e.hits)
		}
		now = now.Add(oidcRefreshCooldown)
		if err := validate(k2); err != nil || e.hits != 2 {
			t.Fatalf("want the rotated key after one refresh, got %v after %d requests", err, e.hits)
		}
	})
}
