# Octanox

A lightweight, opinionated Go web framework and modular authentication stack built on top of [Gin](https://github.com/gin-gonic/gin). Octanox provides structured REST APIs (request parsing, serialization, lifecycle hooks, graceful shutdown, TypeScript client code generation) alongside a unified, modular authentication and OIDC stack.

## Installation

Requires Go 1.27+.

```bash
go get github.com/sevenitynet/octanox
```

## Quick Start

```go
package main

import "github.com/sevenitynet/octanox"

type HelloRequest struct {
	octanox.GetRequest
	Name string `query:"name"`
}

type HelloResponse struct {
	Message string `json:"message"`
}

func main() {
	app := octanox.New()

	app.RegisterPublic("/hello", func(req *HelloRequest) HelloResponse {
		return HelloResponse{Message: "Hello, " + req.Name}
	})

	app.Run()
}
```

## Features

- **Automatic Request Parsing**: Struct tags for path params, query params, headers, JSON body, and authenticated users
- **Unified Modular Auth Stack**: Pick only the authentication building blocks your app needs (sessions, login pipeline, passwords, TOTP, WebAuthn/Passkeys, social OAuth2, OIDC RP, OIDC provider, device/handoff flow, API keys, client credentials)
- **Post-Quantum Ready Cryptography**: `ML-DSA-65` OIDC signing and verification (FIPS 204), `ML-DSA`-first WebAuthn credential parameters, Argon2id password hashing with transparent bcrypt migration, AES-256-GCM `SecretBox` with key rotation, configurable `HS256`/`HS384`/`HS512` JWTs with zero-downtime dual-algorithm transitions
- **Response Serialization**: Register custom serializers to transform domain models into DTOs
- **TypeScript Code Generation**: Generate a typed TypeScript API client from registered routes
- **Lifecycle Hooks & Graceful Shutdown**: Two-phase SIGTERM/SIGINT shutdown with configurable HTTP drain and streaming-safe body idle timeouts

## Package Structure

| Package | Description |
|---------|-------------|
| `octanox` | Core framework: `Instance`, routing, authentication builder, timeouts, graceful shutdown |
| `octanox/auth` | Core auth: `Principal`, `SessionManager`, `ChainAuthenticator`, `Pipeline` + MFA policy, `PasswordHasher` (Argon2id/bcrypt), `SecretBox`, `RateLimiter`, `AuditSink`, `AuthError`, `OriginGuard`, OAuth2/OIDC RP client, Bearer/Basic/API-key/ClientCredentials authenticators |
| `octanox/auth/totp` | TOTP enrollment, replay-guarded verification, and hashed single-use backup codes |
| `octanox/auth/webauthn` | Passkey / WebAuthn registration, login, 2FA proof ceremonies, PQC-first COSE parameters, and COSE algorithm tracking |
| `octanox/auth/social` | External OAuth2 social login/account-linking with PKCE S256, state cookie binding, safe redirects, and `DiscordPreset` |
| `octanox/auth/device` | Device pull approval and desktop/native one-time handoff flows with freshness checks |
| `octanox/auth/oidcserver` | OIDC Authorization Server (discovery, JWKS, authorize/consent, PKCE S256, token exchange, userinfo, `RS256`/`ES384`/`ML-DSA-65` key rotation) |
| `octanox/ctx` | Context type for passing data through serializers |
| `octanox/model` | `User` interface definition |
| `octanox/request` | Request marker types (`GetRequest`, `PostRequest`, etc.) |
| `octanox/router` | `SubRouter` for route grouping |
| `octanox/middleware` | CORS (with release-mode wildcard+credentials guard), Logger, Recovery, `ScrubHeaders`, body idle deadline |
| `octanox/serialize` | Serializer registry |
| `octanox/codegen` | TypeScript client code generation |
| `octanox/errors` | Error handling utilities (`FailedRequest`) |
| `octanox/hook` | Lifecycle hook constants |

## Request Handling

Define request structs with tags to automatically parse incoming requests:

```go
type CreateUserRequest struct {
	octanox.PostRequest
	User   octanox.User    `user:"true"`     // Authenticated user (required)
	ID     string          `path:"id"`       // URL path parameter
	Filter string          `query:"filter"`  // Query parameter
	Token  string          `header:"X-Token"`
	Body   *CreateUserBody `body:"true"`     // JSON body
}
```

### Available Tags

| Tag | Description |
|-----|-------------|
| `path:"name"` | Extract from URL path parameter |
| `query:"name"` | Extract from query string |
| `header:"name"` | Extract from request header |
| `body:"true"` | Parse JSON body into field |
| `user:"true"` | Inject authenticated user (required) |
| `user:"optional"` | Inject authenticated user (optional) |
| `gin:"true"` | Inject raw `*gin.Context` |
| `optional:"true"` | Mark query/header as optional |

## Modular Authentication Stack

Every auth feature is opt-in and configured in Go code (no forced environment variables). Apps can use either Octanox's `Instance.Authenticate(...)` routing or plain Gin routers with `auth.SessionManager` and leaf packages directly.

### Sessions & Access JWTs (`octanox/auth`)

`SessionManager` issues short-lived HMAC access JWTs paired with 256-bit random opaque refresh tokens (your `SessionStore` owns hashing and rotation storage). Access token TTLs are capped at the remaining session lifetime. Implement the optional `TypedSessionStore` interface to check allowed session types before refresh rotation, and optional `SessionTokenAllowlist` for per-session and per-subject JTI revocation.

```go
sm, err := auth.NewSessionManager(auth.SessionConfig{
	AccessSecret:      accessSecret, // >= 32 bytes
	Issuer:            "my-app",
	Audience:          "my-app",
	SigningAlg:        auth.AlgHS512,                             // AlgHS256 (default), AlgHS384, AlgHS512
	VerifySigningAlgs: []string{auth.AlgHS512, auth.AlgHS256},    // optional zero-downtime transition list
	AccessTTL:         time.Hour,
	RefreshTTL:        30 * 24 * time.Hour,
	Store:             mySessionStore,
	Allowlist:         myJTIAllowlist, // optional immediate access-token revocation
	Audit:             myAuditSink,
})
```

Protect Gin or Octanox routes with `ChainAuthenticator`, `SessionManager.Middleware`, `RequireAuth`, `RequireRoles`, `RequireSessionTypes`, `RequireFresh`, and `OriginGuard` (CSRF protection for cookie-authenticated endpoints).

### Password Hashing (`octanox/auth`)

`PasswordHasher` defaults to **Argon2id** (`m=65536` KiB / 64 MiB, `t=2`, `p=1`, 16-byte salt, 32-byte key, up to 1024-byte passwords, with a built-in `DefaultArgon2MaxConcurrency` cap of 4 concurrent Argon2id operations configurable via `MaxConcurrency`) and transparently verifies legacy bcrypt hashes with `needsRehash = true` so accounts upgrade automatically on next login:

```go
hasher := auth.DefaultPasswordHasher() // Argon2id by default; or auth.NewPasswordHasher(cfg)

hash, err := hasher.HashContext(ctx, password)
needsRehash, err := hasher.VerifyContext(ctx, password, storedHash)
if err == nil && needsRehash {
	// Rehash with hasher.HashContext(ctx, password) and persist conditionally
}
```

`Hash` and `Verify` remain available as `context.Background()` wrappers, while `HashContext` and `VerifyContext` abort queued callers when their request context cancels. Empty `storedHash` runs a timing-equalized decoy work factor matching `DecoyAlgorithm` (defaults to the configured `Algorithm`, supporting bcrypt decoys on Argon2id hashers during migrations). Legacy `HashPassword` / `VerifyPassword` helpers remain available for bcrypt callers.

### OAuth2 / OIDC Relying Party (`octanox/auth`)

```go
app.Authenticate(&myOAuth2Provider{}).
	BearerOAuth2(
		oauth2Endpoint,
		[]string{"openid", "profile"},
		clientID,
		clientSecret,
		"https://myapp.com",
		"/dashboard",
		jwtSecret,
		"/auth",
	).
	EnableOIDCValidation("https://issuer.example.com").
	SetAllowedOIDCAlgs([]string{auth.SigningMethodMLDSA65.Alg()}). // pin expected ID-token alg(s)
	SetSigningAlg(auth.AlgHS512, auth.AlgHS256).                   // app-chosen session JWT alg + transition
	SetSessionManager(sm).                                         // optional shared SessionManager
	EnableStateCookie().                                           // HttpOnly login-CSRF state binding
	EnableCookieAuth("session", ".myapp.com", true)
```

- `EnableOIDCValidation(issuer)` verifies ID-token signatures against JWKS (`RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `ML-DSA-44/65/87`), `iss`, `aud`, `exp`, and fails closed when the nonce is missing.
- `SetAllowedOIDCAlgs(algs)` narrows accepted ID-token signing algorithms (e.g. pinning `ML-DSA-65` to block downgrade attacks against multi-key JWKS).
- `ValidateExternalIDToken(ctx, client, idToken, issuer, clientID, nonce)` validates ID tokens of untrusted issuers (e.g. a customer's own IdP) with your SSRF-safe client; it also checks `azp`, `iat` and `sub`, and reports failures as `ErrOIDCIssuer`, `ErrIDTokenSignature`, `ErrIDTokenAudience`, `ErrIDTokenExpired`, `ErrIDTokenNonce` or `ErrIDTokenClaim`.
- Implementing `auth.OAuth2IDTokenUserProvider` (`ProvideForLoginWithIDToken`) passes validated ID-token claims (including `sub`) to your provider so it can cross-check `/userinfo` or `/users/@me` before account lookup/upsert.

### Login Pipeline & MFA Policy (`octanox/auth`)

`Pipeline` orchestrates primary authentication + MFA (supporting both pending-MFA tokens and inline second factors) with per-method MFA policy:

- Passkeys (with User Verification) and OIDC RP logins satisfy MFA by default.
- Social OAuth2 providers require MFA by default unless explicitly opted in via `MFAPolicy.SkipProviders`.
- Rate limiting is enforced before credential verification when MFA verifiers are configured, with separate `MFARatePolicy` (per-subject `MFARateScopeSub`) and `MFAIPRatePolicy` (per-IP `MFARateScopeIP`, defaulting to `max(5*MFARatePolicy.Limit, 50)`) budgets plus `RetryAfter` on `MaxPendingAttempts`.
- When `StateStore` implements `ReadableStateStore` (including `MemoryStateStore` and `ReadableFuncStateStore`), `VerifyPendingMFA` reads challenges non-destructively, tracks per-challenge attempts under `MFARateScopeChallenge`, and atomically `Pop`s only on success or attempt exhaustion.

### TOTP, WebAuthn/Passkeys, Social, Device, and OIDC Server

- **`octanox/auth/totp`**: Enrollment (with optional `CompareAndActivateStore` / `ErrSecretChanged` compare-and-activate safety), verification with single-use replay guard (`ReplayGuard`) and backup-code recovery fallback if secret decryption fails, optional `RateLimiter` (`RateScopeEnroll` / `RateScopeDisable`), `bch:v1:` / peppered HMAC-SHA256 `bch:v2:` (`BackupCodePepper`) backup codes, and context-propagated audit IPs via `auth.WithClientIP`.
- **`octanox/auth/webauthn`**: Registration (with `excludeCredentials` for existing credentials), discoverable login, and 2FA proof ceremonies, `PQCCredentialParameters()` (preferring `ML-DSA-65`/`87`/`44` then `ES384`/`ES512` before classical fallbacks), raw 16-byte or legacy user handles, resilient skipping/auditing of corrupt records, and `CredentialRecord.Algorithm` COSE tracking.
- **`octanox/auth/social`**: Generic OAuth2 social login & account linking (PKCE S256, state cookie binding, `ValidateSafeRedirect`) plus `DiscordPreset`.
- **`octanox/auth/device`**: Device pull flow (with non-destructive polling on `ReadableStateStore`, configurable `UserCodeFormat`, dedicated poll rate-limit budget, and `StartPullWithMeta`) and native/desktop one-time handoff codes (`CreateHandoffWithMeta`) with `MaxAuthTime` freshness checks.
- **`octanox/auth/oidcserver`**: Embeddable OIDC Authorization Server with discovery, JWKS, PKCE S256 (with RFC 9700 downgrade rejection), scope preservation, `RS256` / `ES384` / `ML-DSA-65` signing keys, `SecretBox`-encrypted private key storage with `kid` AAD, and automated key rotation.

### Encryption at Rest (`SecretBox`) & Credentials (`octanox/auth`)

- **`SecretBox`**: AES-256-GCM encryption with versioned prefixes (`enc:`, `fenc:`, `oidc:v1:`), optional AAD, and decrypt-only keyring rotation (`previousKeys`).
- **Machine / API Auth**: `APITokenAuthenticator`, `ClientCredentialsAuthenticator` (with `sha512:` secret hashing), plus `BasicAuthenticator`, `BearerAuthenticator` (supports `SetSigningAlg`), and `ApiKeyAuthenticator`.

## Serialization

Register serializers to transform database entities into DTOs:

```go
app.RegisterSerializer(db.User{}, func(u db.User, ctx octanox.Context) UserDTO {
	return UserDTO{
		ID:   u.ID,
		Name: u.Name,
	}
})
```

## Lifecycle Hooks

```go
app.Hook(hook.Hook_Init, func(i *octanox.Instance) {
	// Called when framework initializes
})

app.Hook(hook.Hook_BeforeStart, func(i *octanox.Instance) {
	// Called before server starts (register routes here)
})

app.Hook(hook.Hook_Start, func(i *octanox.Instance) {
	// Called when server starts
})

app.Hook(hook.Hook_Shutdown, func(i *octanox.Instance) {
	// Called on SIGTERM/SIGINT, before HTTP drain (stop schedulers here)
})

app.Hook(hook.Hook_AfterShutdown, func(i *octanox.Instance) {
	// Called after HTTP server has drained (close DB, flush telemetry here)
})
```

## Graceful Shutdown & Timeouts

Octanox handles `SIGTERM` and `SIGINT` with a two-phase shutdown (`Hook_Shutdown` -> HTTP drain -> `Hook_AfterShutdown`, default drain 30s) and sets streaming-safe HTTP timeouts (no whole-request read/write timeout, so SSE and long streams are never cut off):

```go
app.SetShutdownTimeout(60 * time.Second)
app.SetReadHeaderTimeout(30 * time.Second)
app.SetIdleTimeout(120 * time.Second)
app.SetBodyIdleTimeout(60 * time.Second)
app.SetBodyDrainGrace(2 * time.Second)
```

When both code and environment variables are set, environment variables win so operators can retune without rebuilding.

## OAuth2 State Store

By default, OAuth2/social/WebAuthn/OIDC state is stored in an in-memory `MemoryStateStore` with lazy expiry (implementing `ReadableStateStore` for non-destructive polling). For multi-instance deployments, plug in an external store implementing `OAuthStateStore` or `ReadableStateStore` (`NewReadableFuncStateStore`):

```go
store := auth.NewFuncStateStore(
	func(ctx context.Context, key, value string, ttl time.Duration) error {
		return redisClient.Set(ctx, key, value, ttl).Err()
	},
	func(ctx context.Context, key string) (string, error) {
		val, err := redisClient.GetDel(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			return "", nil
		}
		return val, err
	},
)
```

## Error Handling & Header Scrubbing

```go
app.ErrorHandler(func(err error) {
	sentry.CaptureException(err)
})
app.ErrorContextHandler(func(c *gin.Context, err error) {
	// Capture with request context; 4xx Gin errors are filtered by ErrorCollector
})
app.ExtraSensitiveHeaders([]string{"X-Internal-Token"})
```

In handlers, call `req.Failed(400, "Invalid request")` or return an `*auth.AuthError` (handled uniformly by `router` and `ErrorWriter`). Use `middleware.ScrubHeaders` (with optional extra header names or `ExtraSensitiveHeaders`) to strip sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) before logging or telemetry.

## TypeScript Code Generation

```bash
NOX__DRY_RUN=true NOX__CLIENT_DIR=./frontend/src/api go run .
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `NOX__CORS_ALLOWED_ORIGINS` | CORS allowed origins (`*` with credentials is permitted in dev/test and blocked in `gin.ReleaseMode`) |
| `NOX__DRY_RUN` | Enable dry-run mode for TypeScript code generation |
| `NOX__CLIENT_DIR` | Output directory for generated TypeScript |
| `NOX__GEN_OMIT_URL` | URL prefix to omit from generated function names |
| `NOX__SHUTDOWN_TIMEOUT` | HTTP drain timeout in seconds (default: 30) |
| `NOX__READ_HEADER_TIMEOUT` | Seconds a client may take to send request headers (default: 30) |
| `NOX__IDLE_TIMEOUT` | Seconds a keep-alive connection may sit idle between requests (default: 120) |
| `NOX__BODY_IDLE_TIMEOUT` | Seconds a request body may stall without progress before the read fails (default: 60) |
| `NOX__BODY_DRAIN_GRACE` | Seconds `net/http` may spend draining an unread body (default: 2) |
| `PORT` | Listen port (default: 8080) |

## Version

```go
import "github.com/sevenitynet/octanox"

fmt.Println(octanox.Version) // "1.4.2"
```

## License

MIT
