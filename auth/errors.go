package auth

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

type AuthError struct {
	Code       string
	Status     int
	Message    string
	RetryAfter time.Duration
	Details    map[string]any
	Err        error
}

func (e *AuthError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return "authentication error"
}

func (e *AuthError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func (e *AuthError) Is(target error) bool {
	t, ok := target.(*AuthError)
	if !ok || e == nil || t == nil {
		return false
	}
	return e.Code != "" && e.Code == t.Code
}

func (e *AuthError) clone() *AuthError {
	cp := *e
	if e.Details != nil {
		cp.Details = make(map[string]any, len(e.Details))
		for k, v := range e.Details {
			cp.Details[k] = v
		}
	}
	return &cp
}

func (e *AuthError) WithMessage(msg string) *AuthError {
	cp := e.clone()
	cp.Message = msg
	return cp
}

func (e *AuthError) WithRetryAfter(d time.Duration) *AuthError {
	cp := e.clone()
	cp.RetryAfter = d
	return cp
}

func (e *AuthError) WithDetails(details map[string]any) *AuthError {
	cp := e.clone()
	cp.Details = details
	return cp
}

func (e *AuthError) Wrap(err error) *AuthError {
	cp := e.clone()
	cp.Err = err
	return cp
}

var (
	ErrUnauthorized          = &AuthError{Code: "unauthorized", Status: http.StatusUnauthorized, Message: "Unauthorized"}
	ErrForbidden             = &AuthError{Code: "forbidden", Status: http.StatusForbidden, Message: "Forbidden"}
	ErrBanned                = &AuthError{Code: "account_banned", Status: http.StatusForbidden, Message: "Account is banned"}
	ErrNotActivated          = &AuthError{Code: "account_not_activated", Status: http.StatusForbidden, Message: "Account is not activated"}
	ErrInvalidCredentials    = &AuthError{Code: "invalid_credentials", Status: http.StatusUnauthorized, Message: "Invalid credentials"}
	ErrPasswordTooLong       = &AuthError{Code: "password_too_long", Status: http.StatusBadRequest, Message: "Password exceeds maximum length"}
	ErrWeakPassword          = &AuthError{Code: "weak_password", Status: http.StatusBadRequest, Message: "Password does not meet security requirements"}
	ErrRateLimited           = &AuthError{Code: "rate_limited", Status: http.StatusTooManyRequests, Message: "Too many requests"}
	ErrMFARequired           = &AuthError{Code: "mfa_required", Status: http.StatusForbidden, Message: "Multi-factor authentication required"}
	ErrMFAInvalid            = &AuthError{Code: "mfa_invalid", Status: http.StatusUnauthorized, Message: "Invalid verification code"}
	ErrSessionNotFresh       = &AuthError{Code: "session_not_fresh", Status: http.StatusForbidden, Message: "Recent authentication required"}
	ErrSessionTypeDisallowed = &AuthError{Code: "session_type_disallowed", Status: http.StatusForbidden, Message: "Session type not allowed for this endpoint"}
	ErrRefreshReused         = &AuthError{Code: "refresh_reused", Status: http.StatusUnauthorized, Message: "Refresh token has already been used"}
	ErrCredentialCloned      = &AuthError{Code: "credential_cloned", Status: http.StatusForbidden, Message: "Authenticator credential appears to be cloned"}
	ErrStateInvalid          = &AuthError{Code: "invalid_state", Status: http.StatusBadRequest, Message: "Invalid or expired state"}
	ErrRedirectInvalid       = &AuthError{Code: "invalid_redirect", Status: http.StatusBadRequest, Message: "Invalid redirect URL"}
	ErrAccountNotLinked      = &AuthError{Code: "account_not_linked", Status: http.StatusNotFound, Message: "External account is not linked"}
	ErrProviderAlreadyLinked = &AuthError{Code: "provider_already_linked", Status: http.StatusConflict, Message: "External account is already linked"}
	ErrOIDCIssuer            = &AuthError{Code: "oidc_issuer_invalid", Status: http.StatusBadGateway, Message: "Identity provider is unreachable or its discovery document or keys are invalid"}
	ErrIDTokenSignature      = &AuthError{Code: "id_token_signature_invalid", Status: http.StatusUnauthorized, Message: "ID token signature cannot be verified with the identity provider's keys"}
	ErrIDTokenAudience       = &AuthError{Code: "id_token_audience_invalid", Status: http.StatusUnauthorized, Message: "ID token was issued for a different client"}
	ErrIDTokenExpired        = &AuthError{Code: "id_token_expired", Status: http.StatusUnauthorized, Message: "ID token is expired"}
	ErrIDTokenNonce          = &AuthError{Code: "id_token_nonce_mismatch", Status: http.StatusUnauthorized, Message: "ID token nonce does not match"}
	ErrIDTokenClaim          = &AuthError{Code: "id_token_claim_invalid", Status: http.StatusUnauthorized, Message: "ID token is missing a required claim or has an invalid one"}
)

type ErrorWriter func(c *gin.Context, err error)

func DefaultErrorWriter(c *gin.Context, err error) {
	var ae *AuthError
	if errors.As(err, &ae) && ae != nil {
		status := ae.Status
		if status == 0 {
			status = http.StatusInternalServerError
		}
		body := gin.H{
			"error": ae.Error(),
			"code":  ae.Code,
		}
		if ae.RetryAfter > 0 {
			secs := max(int(math.Ceil(ae.RetryAfter.Seconds())), 1)
			c.Header("Retry-After", strconv.Itoa(secs))
			body["retry_after"] = secs
		}
		if len(ae.Details) > 0 {
			body["details"] = ae.Details
		}
		c.AbortWithStatusJSON(status, body)
		return
	}
	c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
		"error": "Internal Server Error",
		"code":  "internal_error",
	})
}

func resolveErrorWriter(ew ErrorWriter) ErrorWriter {
	if ew != nil {
		return ew
	}
	return DefaultErrorWriter
}
