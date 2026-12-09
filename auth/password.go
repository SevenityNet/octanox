package auth

import (
	"crypto/subtle"
	"errors"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

const (
	DefaultBcryptCost = 12
	MaxPasswordBytes  = 72

	LifecyclePurposeActivation    = "activation"
	LifecyclePurposePasswordReset = "password_reset"
	LifecyclePurposeEmailChange   = "email_change"
	LifecyclePurposeInvitation    = "invitation"
)

// DecoyPasswordHash is a valid cost-12 bcrypt hash used to equalize verification timing for unknown users.
const DecoyPasswordHash = "$2a$12$FwhKvxE/UB5PVa1EHxSZqOp20TzeCLuU7bVzFuikCCimw2QBuBIJq"

func HashPassword(password string, cost int) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}
	if cost <= 0 {
		cost = DefaultBcryptCost
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

func VerifyPassword(password, storedHash string, targetCost int) (needsRehash bool, err error) {
	if len(password) > MaxPasswordBytes {
		return false, ErrPasswordTooLong
	}
	if targetCost <= 0 {
		targetCost = DefaultBcryptCost
	}
	if storedHash == "" {
		_ = bcrypt.CompareHashAndPassword([]byte(DecoyPasswordHash), []byte(password))
		return false, ErrInvalidCredentials
	}
	if err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, ErrInvalidCredentials
		}
		return false, err
	}
	actualCost, err := bcrypt.Cost([]byte(storedHash))
	if err == nil && actualCost < targetCost {
		return true, nil
	}
	return false, nil
}

type PasswordPolicy struct {
	MinLength     int
	MaxBytes      int
	RequireUpper  bool
	RequireLower  bool
	RequireDigit  bool
	RequireSymbol bool
}

func (p PasswordPolicy) Validate(password string) error {
	maxBytes := p.MaxBytes
	if maxBytes <= 0 || maxBytes > MaxPasswordBytes {
		maxBytes = MaxPasswordBytes
	}
	if len(password) > maxBytes {
		return ErrPasswordTooLong
	}
	if p.MinLength > 0 && utf8.RuneCountInString(password) < p.MinLength {
		return ErrWeakPassword
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}
	if (p.RequireUpper && !hasUpper) ||
		(p.RequireLower && !hasLower) ||
		(p.RequireDigit && !hasDigit) ||
		(p.RequireSymbol && !hasSymbol) {
		return ErrWeakPassword
	}
	return nil
}

type LifecycleToken struct {
	Purpose   string
	RawToken  string
	Hash      string
	ExpiresAt time.Time
}

type LifecycleTokenManager struct {
	Now func() time.Time
}

func NewLifecycleTokenManager() *LifecycleTokenManager {
	return &LifecycleTokenManager{Now: time.Now}
}

func (m *LifecycleTokenManager) now() time.Time {
	if m != nil && m.Now != nil {
		return m.Now().UTC()
	}
	return time.Now().UTC()
}

func (m *LifecycleTokenManager) Generate(purpose string, ttl time.Duration) (*LifecycleToken, error) {
	if purpose == "" {
		return nil, errors.New("auth: lifecycle token purpose is required")
	}
	raw, err := GenerateOpaqueToken()
	if err != nil {
		return nil, err
	}
	hash, err := DefaultTokenHash(raw)
	if err != nil {
		return nil, err
	}
	var expiresAt time.Time
	if ttl > 0 {
		expiresAt = m.now().Add(ttl)
	}
	return &LifecycleToken{
		Purpose:   purpose,
		RawToken:  raw,
		Hash:      hash,
		ExpiresAt: expiresAt,
	}, nil
}

func VerifyHashedToken(rawToken, storedHash string) bool {
	if rawToken == "" || storedHash == "" {
		return false
	}
	computed, err := DefaultTokenHash(rawToken)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(storedHash)) == 1
}
