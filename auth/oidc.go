package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

// defaultOAuthHTTPTimeout bounds every outbound OAuth/OIDC call so a stalled upstream cannot hold a handler open.
const defaultOAuthHTTPTimeout = 10 * time.Second

// oidcMaxResponseBytes caps discovery/JWKS JSON reads; a JWKS with dozens of keys stays well under 1 MiB.
const oidcMaxResponseBytes = 1 << 20

const (
	oidcDefaultCacheTTL    = 5 * time.Minute
	oidcMinCacheTTL        = 1 * time.Minute
	oidcMaxCacheTTL        = 15 * time.Minute
	oidcRefreshCooldown    = 10 * time.Second
	oidcMaxCachedIssuers   = 64
	oidcMinRSAModulusBits  = 2048
	oidcMaxRSAExponentByte = 4
	oidcLeeway             = 30 * time.Second
	oidcMaxSubjectChars    = 255
	// An untrusted issuer could otherwise burn over 30s of CPU per login with a 1 Mbit modulus.
	oidcMaxExternalRSAModulusBits = 8192
	oidcMaxExternalKeys           = 100
)

var allowedOIDCAlgs = []string{
	jwt.SigningMethodRS256.Alg(),
	jwt.SigningMethodRS384.Alg(),
	jwt.SigningMethodRS512.Alg(),
	jwt.SigningMethodPS256.Alg(),
	jwt.SigningMethodPS384.Alg(),
	jwt.SigningMethodPS512.Alg(),
	jwt.SigningMethodES256.Alg(),
	jwt.SigningMethodES384.Alg(),
	jwt.SigningMethodES512.Alg(),
	SigningMethodMLDSA44.Alg(),
	SigningMethodMLDSA65.Alg(),
	SigningMethodMLDSA87.Alg(),
}

var allowedRSAAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
}

// boundedHTTPClient layers only a timeout onto base's transport so a host's custom transport/redirect/jar are preserved.
func boundedHTTPClient(base *http.Client, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = defaultOAuthHTTPTimeout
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

// fetchJSONBounded GETs url with the given client and decodes a body-capped JSON response into dst.
func fetchJSONBounded(ctx context.Context, client *http.Client, url string, dst any) error {
	_, err := fetchJSONBoundedWithHeaders(ctx, client, url, dst)
	return err
}

func fetchJSONBoundedWithHeaders(ctx context.Context, client *http.Client, url string, dst any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oauth: unexpected status %d", resp.StatusCode)
	}
	// Read one byte past the cap so an oversized body is an explicit error, not a truncated-JSON decode failure.
	data, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > oidcMaxResponseBytes {
		return nil, errors.New("oauth: response body exceeds size limit")
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return nil, err
	}
	return resp.Header, nil
}

type oidcDiscovery struct {
	JWKSURI string `json:"jwks_uri"`
	Issuer  string `json:"issuer"`
}

type jwkKey struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Alg    string   `json:"alg"`
	N      string   `json:"n"`
	E      string   `json:"e"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
	Pub    string   `json:"pub"`
	Priv   string   `json:"priv"`
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type parsedJWK struct {
	kid         string
	key         any
	allowedAlgs map[string]bool
}

type oidcCacheEntry struct {
	keys        []parsedJWK
	fetchedAt   time.Time
	lastRefresh time.Time
	expiresAt   time.Time
}

type oidcCache struct {
	mu              sync.RWMutex
	entries         map[string]oidcCacheEntry
	now             func() time.Time
	refreshCooldown time.Duration
	maxEntries      int
	// external selects the rules of ValidateExternalIDToken, whose parsed keys must never reach the other callers.
	external bool
}

func newOIDCCache() *oidcCache {
	return &oidcCache{
		entries:         make(map[string]oidcCacheEntry),
		now:             time.Now,
		refreshCooldown: oidcRefreshCooldown,
		maxEntries:      oidcMaxCachedIssuers,
	}
}

var defaultOIDCCache = newOIDCCache()

var externalOIDCCache = newExternalOIDCCache()

func newExternalOIDCCache() *oidcCache {
	c := newOIDCCache()
	c.external = true
	return c
}

func (c *oidcCache) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *oidcCache) get(issuer string, now time.Time) (oidcCacheEntry, bool) {
	if c == nil {
		return oidcCacheEntry{}, false
	}
	c.mu.RLock()
	entry, ok := c.entries[issuer]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return oidcCacheEntry{}, false
	}
	return entry, true
}

func (c *oidcCache) set(issuer string, entry oidcCacheEntry) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, ok := c.entries[issuer]; ok && entry.fetchedAt.Before(existing.fetchedAt) {
		return
	}
	if !entry.expiresAt.After(entry.fetchedAt) {
		delete(c.entries, issuer)
		return
	}
	if c.entries == nil {
		c.entries = make(map[string]oidcCacheEntry)
	}
	limit := c.maxEntries
	if limit <= 0 {
		limit = oidcMaxCachedIssuers
	}
	if _, exists := c.entries[issuer]; !exists && len(c.entries) >= limit {
		c.evictOldestLocked(entry.fetchedAt)
	}
	c.entries[issuer] = entry
}

func (c *oidcCache) tryBeginRefresh(issuer string, now time.Time) bool {
	if c == nil {
		return false
	}
	cooldown := c.refreshCooldown
	if cooldown < 0 {
		cooldown = oidcRefreshCooldown
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[issuer]
	if !ok || now.Sub(entry.lastRefresh) < cooldown {
		return false
	}
	entry.lastRefresh = now
	c.entries[issuer] = entry
	return true
}
func (c *oidcCache) evictOldestLocked(now time.Time) {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range c.entries {
		if !now.Before(v.expiresAt) {
			delete(c.entries, k)
			return
		}
		if oldestKey == "" || v.fetchedAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.fetchedAt
		}
	}
	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

// parseCacheTTL derives a bounded cache lifetime from HTTP Cache-Control headers, returning 0 when caching is disallowed.
func parseCacheTTL(headers ...http.Header) time.Duration {
	hasTTL := false
	minTTL := oidcDefaultCacheTTL
	for _, h := range headers {
		for _, raw := range h.Values("Cache-Control") {
			for part := range strings.SplitSeq(strings.ToLower(raw), ",") {
				token := strings.TrimSpace(part)
				if token == "no-store" || token == "no-cache" {
					return 0
				}
				if val, ok := strings.CutPrefix(token, "max-age="); ok {
					secs, err := strconv.Atoi(strings.Trim(val, `"`))
					if err != nil {
						continue
					}
					if secs <= 0 {
						return 0
					}
					d := time.Duration(secs) * time.Second
					if !hasTTL || d < minTTL {
						minTTL = d
						hasTTL = true
					}
				}
			}
		}
	}
	if !hasTTL {
		return oidcDefaultCacheTTL
	}
	if minTTL < oidcMinCacheTTL {
		return oidcMinCacheTTL
	}
	if minTTL > oidcMaxCacheTTL {
		return oidcMaxCacheTTL
	}
	return minTTL
}

func parseJWK(k jwkKey, external bool) (parsedJWK, bool) {
	if k.Kid == "" && !external {
		return parsedJWK{}, false
	}
	if k.Use != "" && k.Use != "sig" {
		return parsedJWK{}, false
	}
	if k.KeyOps != nil && !slices.Contains(k.KeyOps, "verify") {
		return parsedJWK{}, false
	}
	switch k.Kty {
	case "RSA":
		return parseRSAJWK(k, external)
	case "EC":
		return parseECJWK(k)
	case "AKP":
		return parseAKPJWK(k)
	default:
		return parsedJWK{}, false
	}
}

func parseRSAJWK(k jwkKey, external bool) (parsedJWK, bool) {
	if k.N == "" || k.E == "" {
		return parsedJWK{}, false
	}
	nBytes, errN := base64.RawURLEncoding.DecodeString(k.N)
	eBytes, errE := base64.RawURLEncoding.DecodeString(k.E)
	if errN != nil || errE != nil || len(eBytes) == 0 || len(eBytes) > oidcMaxRSAExponentByte {
		return parsedJWK{}, false
	}
	n := new(big.Int).SetBytes(nBytes)
	if n.BitLen() < oidcMinRSAModulusBits || external && n.BitLen() > oidcMaxExternalRSAModulusBits {
		return parsedJWK{}, false
	}
	e := 0
	for _, b := range eBytes {
		e = e<<8 + int(b)
	}
	if e < 3 || e%2 == 0 {
		return parsedJWK{}, false
	}
	alg := k.Alg
	if alg == "" {
		alg = jwt.SigningMethodRS256.Alg()
	} else if !allowedRSAAlgs[alg] {
		return parsedJWK{}, false
	}
	algs := map[string]bool{alg: true}
	if k.Alg == "" && external {
		algs = allowedRSAAlgs
	}
	return parsedJWK{key: &rsa.PublicKey{N: n, E: e}, allowedAlgs: algs}, true
}

func parseECJWK(k jwkKey) (parsedJWK, bool) {
	var (
		curve    elliptic.Curve
		coordLen int
		alg      string
	)
	switch k.Crv {
	case "P-256":
		curve, coordLen, alg = elliptic.P256(), 32, jwt.SigningMethodES256.Alg()
	case "P-384":
		curve, coordLen, alg = elliptic.P384(), 48, jwt.SigningMethodES384.Alg()
	case "P-521":
		curve, coordLen, alg = elliptic.P521(), 66, jwt.SigningMethodES512.Alg()
	default:
		return parsedJWK{}, false
	}
	if k.Alg != "" && k.Alg != alg {
		return parsedJWK{}, false
	}
	xBytes, errX := base64.RawURLEncoding.DecodeString(k.X)
	yBytes, errY := base64.RawURLEncoding.DecodeString(k.Y)
	if errX != nil || errY != nil || len(xBytes) != coordLen || len(yBytes) != coordLen {
		return parsedJWK{}, false
	}
	uncompressed := make([]byte, 1+2*coordLen)
	uncompressed[0] = 0x04
	copy(uncompressed[1:], xBytes)
	copy(uncompressed[1+coordLen:], yBytes)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return parsedJWK{}, false
	}
	return parsedJWK{key: pub, allowedAlgs: map[string]bool{alg: true}}, true
}

func parseAKPJWK(k jwkKey) (parsedJWK, bool) {
	var params mldsa.Parameters
	switch k.Alg {
	case SigningMethodMLDSA44.Alg():
		params = mldsa.MLDSA44()
	case SigningMethodMLDSA65.Alg():
		params = mldsa.MLDSA65()
	case SigningMethodMLDSA87.Alg():
		params = mldsa.MLDSA87()
	default:
		return parsedJWK{}, false
	}
	if k.Pub == "" || k.Priv != "" {
		return parsedJWK{}, false
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(k.Pub)
	if err != nil {
		return parsedJWK{}, false
	}
	pub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return parsedJWK{}, false
	}
	return parsedJWK{key: pub, allowedAlgs: map[string]bool{k.Alg: true}}, true
}

func fetchOIDCKeys(ctx context.Context, client *http.Client, issuer string, now time.Time, external bool) (oidcCacheEntry, error) {
	if external && (!strings.HasPrefix(issuer, "https://") || strings.ContainsAny(issuer, "?#")) {
		return oidcCacheEntry{}, errors.New("issuer must use https and have no query or fragment")
	}
	discoveryURL := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	var disc oidcDiscovery
	discHeaders, err := fetchJSONBoundedWithHeaders(ctx, client, discoveryURL, &disc)
	if err != nil {
		return oidcCacheEntry{}, err
	}
	if disc.Issuer == "" || disc.JWKSURI == "" {
		return oidcCacheEntry{}, errors.New("invalid discovery document")
	}
	if disc.Issuer != issuer {
		return oidcCacheEntry{}, errors.New("discovery issuer mismatch")
	}
	if external && !strings.HasPrefix(disc.JWKSURI, "https://") {
		return oidcCacheEntry{}, errors.New("jwks_uri must use https")
	}

	var jwks jwksResponse
	jwksHeaders, err := fetchJSONBoundedWithHeaders(ctx, client, disc.JWKSURI, &jwks)
	if err != nil {
		return oidcCacheEntry{}, err
	}

	if external && len(jwks.Keys) > oidcMaxExternalKeys {
		return oidcCacheEntry{}, errors.New("too many keys")
	}

	keys := make([]parsedJWK, 0, len(jwks.Keys))
	for _, k := range jwks.Keys {
		if parsed, ok := parseJWK(k, external); ok {
			parsed.kid = k.Kid
			keys = append(keys, parsed)
		}
	}
	ttl := parseCacheTTL(discHeaders, jwksHeaders)
	return oidcCacheEntry{
		keys:        keys,
		fetchedAt:   now,
		lastRefresh: now,
		expiresAt:   now.Add(ttl),
	}, nil
}

func resolveOIDCAlgs(pinned []string) ([]string, error) {
	if len(pinned) == 0 {
		return allowedOIDCAlgs, nil
	}
	out := make([]string, 0, len(pinned))
	for _, alg := range pinned {
		if slices.Contains(allowedOIDCAlgs, alg) && !slices.Contains(out, alg) {
			out = append(out, alg)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("oauth: no valid OIDC signing algorithms configured")
	}
	return out, nil
}

// ValidateIDTokenWithIssuer validates an OIDC ID token against the given issuer using JWKS discovery.
func ValidateIDTokenWithIssuer(idToken string, issuer string, clientID string, expectedNonce string) error {
	_, err := validateIDTokenWithIssuerCached(context.Background(), boundedHTTPClient(nil, 0), defaultOIDCCache, idToken, issuer, clientID, expectedNonce, nil)
	return err
}

// validateIDTokenWithIssuer runs discovery + JWKS validation over the supplied bounded client and context and returns the validated claims.
func validateIDTokenWithIssuer(ctx context.Context, client *http.Client, idToken string, issuer string, clientID string, expectedNonce string, allowedAlgs []string) (jwt.MapClaims, error) {
	return validateIDTokenWithIssuerCached(ctx, client, defaultOIDCCache, idToken, issuer, clientID, expectedNonce, allowedAlgs)
}

// ValidateExternalIDToken validates an ID token of an untrusted third-party issuer and returns its claims; client makes every request and must itself refuse private addresses and redirects.
func ValidateExternalIDToken(ctx context.Context, client *http.Client, idToken string, issuer string, clientID string, expectedNonce string) (map[string]any, error) {
	if client == nil || clientID == "" || expectedNonce == "" {
		return nil, errors.New("oauth: HTTP client, client ID and nonce are required")
	}
	claims, err := validateIDTokenWithIssuerCached(ctx, boundedHTTPClient(client, client.Timeout), externalOIDCCache, idToken, issuer, clientID, expectedNonce, nil)
	if err != nil {
		return nil, classifyIDTokenError(err)
	}
	aud, _ := claims.GetAudience()
	azp, hasAZP := claims["azp"]
	if hasAZP && azp != clientID {
		return nil, ErrIDTokenAudience.Wrap(errors.New("azp is not the client ID"))
	}
	if !hasAZP && len(aud) > 1 {
		return nil, ErrIDTokenClaim.Wrap(errors.New("azp is required with several audiences"))
	}
	if iat, err := claims.GetIssuedAt(); err != nil || iat == nil || iat.After(time.Now().Add(oidcLeeway)) {
		return nil, ErrIDTokenClaim.Wrap(errors.New("iat is missing, invalid or in the future"))
	}
	if sub, _ := claims["sub"].(string); sub == "" || utf8.RuneCountInString(sub) > oidcMaxSubjectChars {
		return nil, ErrIDTokenClaim.Wrap(errors.New("sub is missing, not a string or too long"))
	}
	return claims, nil
}

// classifyIDTokenError relies on jwt wrapping every parse failure in one of its sentinels, so anything else came from fetching the keys.
func classifyIDTokenError(err error) error {
	switch {
	case errors.Is(err, errNonceMismatch):
		return ErrIDTokenNonce.Wrap(err)
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return ErrIDTokenAudience.Wrap(err)
	case errors.Is(err, jwt.ErrTokenExpired):
		return ErrIDTokenExpired.Wrap(err)
	case errors.Is(err, errMissingNonce), errors.Is(err, jwt.ErrTokenInvalidClaims):
		return ErrIDTokenClaim.Wrap(err)
	case errors.Is(err, jwt.ErrTokenMalformed), errors.Is(err, jwt.ErrTokenUnverifiable), errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return ErrIDTokenSignature.Wrap(err)
	default:
		return ErrOIDCIssuer.Wrap(err)
	}
}

var (
	errUnknownKID    = errors.New("unknown kid")
	errMissingNonce  = errors.New("missing nonce")
	errNonceMismatch = errors.New("nonce mismatch")
)

func validateIDTokenWithIssuerCached(ctx context.Context, client *http.Client, cache *oidcCache, idToken string, issuer string, clientID string, expectedNonce string, allowedAlgs []string) (jwt.MapClaims, error) {
	effectiveAlgs, err := resolveOIDCAlgs(allowedAlgs)
	if err != nil {
		return nil, err
	}
	now := cache.currentTime()
	external := cache != nil && cache.external

	entry, fromCache := cache.get(issuer, now)
	if !fromCache {
		entry, err = fetchOIDCKeys(ctx, client, issuer, now, external)
		if err != nil {
			return nil, err
		}
		cache.set(issuer, entry)
	}

	claims, err := parseAndVerifyIDToken(idToken, entry.keys, issuer, clientID, expectedNonce, effectiveAlgs, external)
	// Without a kid, a rotated key shows up only as a bad signature.
	stale := errors.Is(err, errUnknownKID) || external && errors.Is(err, jwt.ErrTokenSignatureInvalid)
	if fromCache && stale && cache.tryBeginRefresh(issuer, now) {
		refreshed, fetchErr := fetchOIDCKeys(ctx, client, issuer, now, external)
		if fetchErr != nil {
			return nil, fetchErr
		}
		cache.set(issuer, refreshed)
		return parseAndVerifyIDToken(idToken, refreshed.keys, issuer, clientID, expectedNonce, effectiveAlgs, external)
	}
	return claims, err
}

func parseAndVerifyIDToken(idToken string, keys []parsedJWK, issuer string, clientID string, expectedNonce string, allowedAlgs []string, external bool) (jwt.MapClaims, error) {
	token, err := jwt.Parse(idToken, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" && !external {
			return nil, errors.New("missing kid")
		}
		if external {
			// Keys of different types may share a kid (RFC 7517), so the algorithm decides and exactly one key must fit.
			fitting := slices.DeleteFunc(slices.Clone(keys), func(k parsedJWK) bool {
				return kid != "" && k.kid != kid || !k.allowedAlgs[t.Method.Alg()]
			})
			if len(fitting) != 1 {
				return nil, fmt.Errorf("%w: %d keys fit", errUnknownKID, len(fitting))
			}
			return fitting[0].key, nil
		}
		i := slices.IndexFunc(keys, func(k parsedJWK) bool { return k.kid == kid })
		if i < 0 {
			return nil, errUnknownKID
		}
		if !keys[i].allowedAlgs[t.Method.Alg()] {
			return nil, errors.New("unexpected signing method")
		}
		return keys[i].key, nil
	},
		jwt.WithValidMethods(allowedAlgs),
		jwt.WithAudience(clientID),
		jwt.WithIssuer(issuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(oidcLeeway),
	)
	if err != nil {
		return nil, err
	}
	if !token.Valid {
		return nil, errors.New("invalid token")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid token claims")
	}
	if expectedNonce != "" {
		nonceVal, has := claims["nonce"]
		if !has {
			return nil, errMissingNonce
		}
		nonceStr, ok2 := nonceVal.(string)
		if !ok2 || nonceStr != expectedNonce {
			return nil, errNonceMismatch
		}
	}
	return claims, nil
}
