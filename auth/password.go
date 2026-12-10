package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

type PasswordAlg string

const (
	PasswordAlgArgon2id PasswordAlg = "argon2id"
	PasswordAlgBcrypt   PasswordAlg = "bcrypt"

	DefaultBcryptCost           = 12
	DefaultArgon2MaxConcurrency = 4
	MaxPasswordBytes            = 72
	MaxArgon2PasswordBytes      = 1024

	argon2MaxMemory     uint32 = 1024 * 1024
	argon2MaxIterations uint32 = 64
	argon2MinSaltBytes  uint32 = 8
	argon2MaxSaltBytes  uint32 = 128
	argon2MinKeyBytes   uint32 = 16
	argon2MaxKeyBytes   uint32 = 128

	LifecyclePurposeActivation    = "activation"
	LifecyclePurposePasswordReset = "password_reset"
	LifecyclePurposeEmailChange   = "email_change"
	LifecyclePurposeInvitation    = "invitation"
)

// DecoyPasswordHash is a valid cost-12 bcrypt hash used to equalize verification timing for unknown users.
const DecoyPasswordHash = "$2a$12$FwhKvxE/UB5PVa1EHxSZqOp20TzeCLuU7bVzFuikCCimw2QBuBIJq"

var argon2DecoySalt = []byte("octanox-decoy-16")

type Argon2Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

var DefaultArgon2Params = Argon2Params{
	Memory:      64 * 1024,
	Iterations:  2,
	Parallelism: 1,
	SaltLength:  16,
	KeyLength:   32,
}

type PasswordHasherConfig struct {
	Algorithm      PasswordAlg
	DecoyAlgorithm PasswordAlg
	Argon2         Argon2Params
	BcryptCost     int
	MaxBytes       int
	MaxConcurrency int
}

type PasswordHasher struct {
	alg         PasswordAlg
	decoyAlg    PasswordAlg
	argon2      Argon2Params
	bcryptCost  int
	bcryptDecoy []byte
	maxBytes    int
	sem         chan struct{}
}

func NewPasswordHasher(cfg PasswordHasherConfig) (*PasswordHasher, error) {
	alg := cfg.Algorithm
	if alg == "" {
		alg = PasswordAlgArgon2id
	}
	if alg != PasswordAlgArgon2id && alg != PasswordAlgBcrypt {
		return nil, fmt.Errorf("auth: unsupported password algorithm %q", alg)
	}
	decoyAlg := cfg.DecoyAlgorithm
	if decoyAlg == "" {
		decoyAlg = alg
	}
	if decoyAlg != PasswordAlgArgon2id && decoyAlg != PasswordAlgBcrypt {
		return nil, fmt.Errorf("auth: unsupported decoy password algorithm %q", decoyAlg)
	}

	p := cfg.Argon2
	if p.Memory == 0 {
		p.Memory = DefaultArgon2Params.Memory
	}
	if p.Iterations == 0 {
		p.Iterations = DefaultArgon2Params.Iterations
	}
	if p.Parallelism == 0 {
		p.Parallelism = DefaultArgon2Params.Parallelism
	}
	if p.SaltLength == 0 {
		p.SaltLength = DefaultArgon2Params.SaltLength
	}
	if p.KeyLength == 0 {
		p.KeyLength = DefaultArgon2Params.KeyLength
	}
	if p.Memory > argon2MaxMemory {
		return nil, fmt.Errorf("auth: argon2 memory %d exceeds maximum %d KiB", p.Memory, argon2MaxMemory)
	}
	if p.Iterations > argon2MaxIterations {
		return nil, fmt.Errorf("auth: argon2 iterations %d exceeds maximum %d", p.Iterations, argon2MaxIterations)
	}
	if p.SaltLength < argon2MinSaltBytes || p.SaltLength > argon2MaxSaltBytes {
		return nil, fmt.Errorf("auth: argon2 salt length %d out of range [%d,%d]", p.SaltLength, argon2MinSaltBytes, argon2MaxSaltBytes)
	}
	if p.KeyLength < argon2MinKeyBytes || p.KeyLength > argon2MaxKeyBytes {
		return nil, fmt.Errorf("auth: argon2 key length %d out of range [%d,%d]", p.KeyLength, argon2MinKeyBytes, argon2MaxKeyBytes)
	}

	cost := cfg.BcryptCost
	if cost <= 0 {
		cost = DefaultBcryptCost
	}
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("auth: bcrypt cost %d out of range [%d,%d]", cost, bcrypt.MinCost, bcrypt.MaxCost)
	}

	maxBytes := cfg.MaxBytes
	if maxBytes <= 0 {
		if alg == PasswordAlgBcrypt {
			maxBytes = MaxPasswordBytes
		} else {
			maxBytes = MaxArgon2PasswordBytes
		}
	}
	if alg == PasswordAlgBcrypt && maxBytes > MaxPasswordBytes {
		maxBytes = MaxPasswordBytes
	}

	var bcryptDecoy []byte
	if alg == PasswordAlgBcrypt || decoyAlg == PasswordAlgBcrypt {
		if cost == DefaultBcryptCost {
			bcryptDecoy = []byte(DecoyPasswordHash)
		} else {
			decoy, err := bcrypt.GenerateFromPassword([]byte("octanox-decoy"), cost)
			if err != nil {
				return nil, fmt.Errorf("auth: bcrypt decoy generation failed: %w", err)
			}
			bcryptDecoy = decoy
		}
	}

	if cfg.MaxConcurrency < 0 {
		return nil, fmt.Errorf("auth: max concurrency must be >= 0, got %d", cfg.MaxConcurrency)
	}
	semSize := cfg.MaxConcurrency
	if semSize == 0 {
		semSize = DefaultArgon2MaxConcurrency
	}

	return &PasswordHasher{
		alg:         alg,
		decoyAlg:    decoyAlg,
		argon2:      p,
		bcryptCost:  cost,
		bcryptDecoy: bcryptDecoy,
		maxBytes:    maxBytes,
		sem:         make(chan struct{}, semSize),
	}, nil
}

func DefaultPasswordHasher() *PasswordHasher {
	h, err := NewPasswordHasher(PasswordHasherConfig{})
	if err != nil {
		panic(err)
	}
	return h
}

func (h *PasswordHasher) acquire(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.sem == nil {
		return func() {}, nil
	}
	select {
	case h.sem <- struct{}{}:
		return func() { <-h.sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *PasswordHasher) Hash(password string) (string, error) {
	return h.HashContext(context.Background(), password)
}

func (h *PasswordHasher) HashContext(ctx context.Context, password string) (string, error) {
	if len(password) > h.maxBytes {
		return "", ErrPasswordTooLong
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	switch h.alg {
	case PasswordAlgArgon2id:
		release, err := h.acquire(ctx)
		if err != nil {
			return "", err
		}
		defer release()
		salt := make([]byte, h.argon2.SaltLength)
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return "", fmt.Errorf("auth: argon2 salt generation failed: %w", err)
		}
		key := argon2.IDKey([]byte(password), salt, h.argon2.Iterations, h.argon2.Memory, h.argon2.Parallelism, h.argon2.KeyLength)
		return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
			argon2.Version,
			h.argon2.Memory,
			h.argon2.Iterations,
			h.argon2.Parallelism,
			base64.RawStdEncoding.EncodeToString(salt),
			base64.RawStdEncoding.EncodeToString(key),
		), nil
	case PasswordAlgBcrypt:
		hash, err := bcrypt.GenerateFromPassword([]byte(password), h.bcryptCost)
		if err != nil {
			return "", err
		}
		return string(hash), nil
	default:
		return "", fmt.Errorf("auth: unsupported password algorithm %q", h.alg)
	}
}

func (h *PasswordHasher) Verify(password, storedHash string) (needsRehash bool, err error) {
	return h.VerifyContext(context.Background(), password, storedHash)
}

func (h *PasswordHasher) VerifyContext(ctx context.Context, password, storedHash string) (needsRehash bool, err error) {
	if len(password) > h.maxBytes {
		return false, ErrPasswordTooLong
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	if storedHash == "" {
		if h.decoyAlg == PasswordAlgBcrypt {
			// Truncate to MaxPasswordBytes so >72B inputs still execute full bcrypt work.
			pw := password
			if len(pw) > MaxPasswordBytes {
				pw = pw[:MaxPasswordBytes]
			}
			_ = bcrypt.CompareHashAndPassword(h.bcryptDecoy, []byte(pw))
		} else {
			release, err := h.acquire(ctx)
			if err != nil {
				return false, err
			}
			defer release()
			_ = argon2.IDKey([]byte(password), argon2DecoySalt, h.argon2.Iterations, h.argon2.Memory, h.argon2.Parallelism, h.argon2.KeyLength)
		}
		return false, ErrInvalidCredentials
	}
	if strings.HasPrefix(storedHash, "$argon2id$") {
		m, t, p, keyLen, err := h.verifyArgon2id(ctx, password, storedHash)
		if err != nil {
			return false, err
		}
		rehash := h.alg != PasswordAlgArgon2id ||
			m < h.argon2.Memory ||
			t < h.argon2.Iterations ||
			p < h.argon2.Parallelism ||
			keyLen < h.argon2.KeyLength
		return rehash, nil
	}
	if isBcryptHash(storedHash) {
		// Spend matching bcrypt work even for >72B inputs so callers cannot distinguish legacy bcrypt accounts by timing.
		if len(password) > MaxPasswordBytes {
			_ = bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password[:MaxPasswordBytes]))
			return false, ErrInvalidCredentials
		}
		if err := bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password)); err != nil {
			if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
				return false, ErrInvalidCredentials
			}
			return false, ErrInvalidCredentials.Wrap(err)
		}
		actualCost, costErr := bcrypt.Cost([]byte(storedHash))
		rehash := h.alg != PasswordAlgBcrypt || (costErr == nil && actualCost < h.bcryptCost)
		return rehash, nil
	}
	return false, ErrInvalidCredentials
}

func isBcryptHash(s string) bool {
	return strings.HasPrefix(s, "$2a$") || strings.HasPrefix(s, "$2b$") || strings.HasPrefix(s, "$2y$")
}

func parseArgon2idPHC(encoded string) (memory, iterations uint32, parallelism uint8, salt, key []byte, err error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return 0, 0, 0, nil, nil, errors.New("auth: invalid argon2id PHC format")
	}
	paramParts := strings.Split(parts[3], ",")
	if len(paramParts) != 3 {
		return 0, 0, 0, nil, nil, errors.New("auth: invalid argon2id parameters")
	}
	mStr, okM := strings.CutPrefix(paramParts[0], "m=")
	tStr, okT := strings.CutPrefix(paramParts[1], "t=")
	pStr, okP := strings.CutPrefix(paramParts[2], "p=")
	if !okM || !okT || !okP {
		return 0, 0, 0, nil, nil, errors.New("auth: invalid argon2id parameter names")
	}
	mVal, errM := strconv.ParseUint(mStr, 10, 32)
	tVal, errT := strconv.ParseUint(tStr, 10, 32)
	pVal, errP := strconv.ParseUint(pStr, 10, 8)
	if errM != nil || errT != nil || errP != nil {
		return 0, 0, 0, nil, nil, errors.New("auth: invalid argon2id parameter values")
	}
	m := uint32(mVal)
	t := uint32(tVal)
	p := uint8(pVal)
	if m == 0 || m > argon2MaxMemory || t == 0 || t > argon2MaxIterations || p == 0 {
		return 0, 0, 0, nil, nil, errors.New("auth: argon2id parameters out of bounds")
	}
	salt, err = base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || uint32(len(salt)) < argon2MinSaltBytes || uint32(len(salt)) > argon2MaxSaltBytes {
		return 0, 0, 0, nil, nil, errors.New("auth: invalid argon2id salt")
	}
	key, err = base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || uint32(len(key)) < argon2MinKeyBytes || uint32(len(key)) > argon2MaxKeyBytes {
		return 0, 0, 0, nil, nil, errors.New("auth: invalid argon2id key")
	}
	return m, t, p, salt, key, nil
}

func (h *PasswordHasher) verifyArgon2id(ctx context.Context, password, storedHash string) (memory, iterations uint32, parallelism uint8, keyLen uint32, err error) {
	m, t, p, salt, key, parseErr := parseArgon2idPHC(storedHash)
	if parseErr != nil {
		return 0, 0, 0, 0, ErrInvalidCredentials.Wrap(parseErr)
	}
	release, err := h.acquire(ctx)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer release()
	computed := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(key)))
	if subtle.ConstantTimeCompare(computed, key) != 1 {
		return 0, 0, 0, 0, ErrInvalidCredentials
	}
	return m, t, p, uint32(len(key)), nil
}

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
	if maxBytes <= 0 {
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
