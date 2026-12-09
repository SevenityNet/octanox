# Octanox Migration Guide

## v1.4.0 Changes (Unified Modular Auth Stack & PQC Hardening)

v1.4.0 keeps the `github.com/sevenitynet/octanox` module path and preserves backward compatibility for existing v1.3.0 callers while introducing the unified modular authentication stack.

### Security Behavioral Changes to Check Before Upgrading

1. **OIDC callback fails closed on missing nonce**: When `EnableOIDCValidation` is enabled, the OAuth2 callback now rejects state entries missing a stored nonce. Standard `/login` flows always store one.
2. **CORS wildcard with credentials blocked in `gin.ReleaseMode`**: `NOX__CORS_ALLOWED_ORIGINS=*` continues to work with credentials in dev/test modes, but is rejected in `gin.ReleaseMode` to prevent cross-origin credential exposure. Set explicit origins in production.
3. **Verify `id_token` subject in OIDC RPs (recommended)**: Implement `auth.OAuth2IDTokenUserProvider` (`ProvideForLoginWithIDToken`) so your app verifies `idTokenClaims["sub"]` matches the subject returned by your userinfo/profile endpoint before account lookup or upsert.

### Opt-In Adoption Guide

- **Pin OIDC ID-token signing algorithms (RP)**: Call `.SetAllowedOIDCAlgs([]string{auth.SigningMethodMLDSA65.Alg()})` on `OAuth2BearerAuthenticator` once your IdP issues `ML-DSA-65` tokens for that client.
- **Upgrade symmetric access JWTs (`HS256` -> `HS384`/`HS512`) with zero downtime**: Set `SigningAlg: auth.AlgHS512` and `VerifySigningAlgs: []string{auth.AlgHS512, auth.AlgHS256}` on `SessionConfig` (or `.SetSigningAlg(auth.AlgHS512, auth.AlgHS256)` on `OAuth2BearerAuthenticator` / `BearerAuthenticator`). Live `HS256` tokens remain valid until expiry while all new tokens use `HS512`.
- **Switch passwords to Argon2id with automatic bcrypt migration**: Use `auth.DefaultPasswordHasher()` (or `auth.NewPasswordHasher(cfg)`). `Verify` accepts both `$argon2id$` and legacy bcrypt (`$2a$`/`$2b$`/`$2y$`) hashes and returns `needsRehash = true` when a bcrypt account logs in, allowing transparent migration on next login without forcing password resets.
- **Modular auth leaf packages**: Import only what your app uses: `octanox/auth/totp`, `octanox/auth/webauthn`, `octanox/auth/social`, `octanox/auth/device`, and `octanox/auth/oidcserver`.

---

## Overview

Octanox has been restructured into subpackages for better organization.
**Backwards compatibility is fully maintained** - existing code continues to work.

## Re-exports

These types are re-exported from the root `octanox` package for convenience and will remain for now:

| Root Import | Direct Import |
|-------------|---------------|
| `octanox.User` | `octanox/model.User` |
| `octanox.Context` | `octanox/ctx.Context` |
| `octanox.SubRouter` | `octanox/router.SubRouter` |
| `octanox.OAuth2UserProvider` | `octanox/auth.OAuth2UserProvider` |
| `octanox.GetRequest` | `octanox/request.GetRequest` |
| `octanox.PostRequest` | `octanox/request.PostRequest` |
| `octanox.PutRequest` | `octanox/request.PutRequest` |
| `octanox.DeleteRequest` | `octanox/request.DeleteRequest` |
| `octanox.PatchRequest` | `octanox/request.PatchRequest` |

## Preferred Imports for New Code

While the root imports work, new code may prefer direct subpackage imports:

### Before (still works)
```go
import "github.com/sevenitynet/octanox"

type MyRequest struct {
    octanox.GetRequest
    User octanox.User `user:"true"`
}

func handler(req *MyRequest) (any, octanox.Context) { ... }
```

### After (optional alternative for new code)
```go
import (
    "github.com/sevenitynet/octanox"
    "github.com/sevenitynet/octanox/ctx"
    "github.com/sevenitynet/octanox/model"
    "github.com/sevenitynet/octanox/request"
)

type MyRequest struct {
    request.GetRequest
    User model.User `user:"true"`
}

func handler(req *MyRequest) (any, ctx.Context) { ... }
```

## Subpackage Reference

| Package | Contents |
|---------|----------|
| `octanox` | Instance, New(), Run(), Authenticate(), RegisterSerializer() |
| `octanox/auth` | OAuth2UserProvider, Authenticator, BearerAuthenticator, OAuth2BearerAuthenticator, PKCE, OAuthStateStore |
| `octanox/ctx` | Context type and helpers (FromMap, FromQuery) |
| `octanox/model` | User interface |
| `octanox/request` | GetRequest, PostRequest, PutRequest, DeleteRequest, PatchRequest |
| `octanox/router` | SubRouter, Register(), RegisterPublic() |
| `octanox/middleware` | CORS, Recovery, Logger middleware |
| `octanox/serialize` | Serializer registry |
| `octanox/codegen` | TypeScript client generation |
| `octanox/errors` | Error wrapper, FailedRequest |
| `octanox/hook` | Hook type and lifecycle constants |

## No Action Required

Existing applications do not need to change any imports. The re-exports have zero runtime cost (Go type aliases).

---

## Go 1.27 and the standard library `uuid` package (breaking)

Octanox now requires Go 1.27 and uses the standard library `uuid` package instead of `github.com/google/uuid`. `model.User.ID()`, `UserProvider.ProvideByID`, `OAuth2UserProvider.ProvideByID` and `ProvideByIDWithClaims` take or return `uuid.UUID` from `"uuid"`.

Both types are `[16]byte`, so an application that keeps `github.com/google/uuid` internally converts at the boundary:

```go
import (
    stduuid "uuid"

    "github.com/google/uuid"
)

func (u User) ID() stduuid.UUID { return stduuid.UUID(u.UUID) }

func (p *Provider) ProvideByID(id stduuid.UUID) (octanox.User, error) {
    return p.find(uuid.UUID(id))
}
```

---

## v1.1.0 Changes

### Graceful Shutdown (automatic)

`Run()` now handles `SIGTERM` in addition to `SIGINT`, and gracefully drains HTTP connections before exiting. This is fully automatic — no code changes needed.

New hook `Hook_AfterShutdown` fires after HTTP drain completes:

```go
nox.Hook(hook.Hook_Shutdown, func(_ *octanox.Instance) {
    scheduler.Stop()  // stop background work before drain
})

nox.Hook(hook.Hook_AfterShutdown, func(_ *octanox.Instance) {
    sqlDB.Close()                    // close DB after drain
    sentry.Flush(5 * time.Second)    // flush telemetry
})
```

### OAuth2 State Store (opt-in)

`StateMap` and `StringStateMap` have been replaced by the `OAuthStateStore` interface. The default `MemoryStateStore` behaves identically to the old types — **no changes needed for single-instance apps**.

For multi-instance deployments, use `SetStateStore()` with a `FuncStateStore`:

```go
store := auth.NewFuncStateStore(setFn, popFn)
authenticator.SetStateStore(store)
```

### New Environment Variables

| Variable | Description |
|----------|-------------|
| `NOX__SHUTDOWN_TIMEOUT` | HTTP drain timeout in seconds (default: 30) |
| `PORT` | Listen port (default: 8080) |
