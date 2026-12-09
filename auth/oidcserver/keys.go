package oidcserver

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/auth"
)

const (
	AlgRS256   = "RS256"
	AlgES384   = "ES384"
	AlgMLDSA65 = "ML-DSA-65"

	DefaultKeyPrefix           = "oidc:v1:"
	DefaultKeyMaxAge           = 180 * 24 * time.Hour
	DefaultKeyPublishLead      = 48 * time.Hour
	DefaultKeyRetiredRetention = 30 * 24 * time.Hour
)

var (
	SupportedAlgs  = []string{AlgRS256, AlgES384, AlgMLDSA65}
	ErrKeyNotFound = errors.New("oidcserver: signing key not found")
)

type SigningKeyRecord struct {
	KID                 string
	Algorithm           string
	EncryptedPrivateKey string
	Active              bool
	CreatedAt           time.Time
	RetiredAt           *time.Time
}

func (r SigningKeyRecord) EffectiveAlgorithm() string {
	if r.Algorithm == "" {
		return AlgRS256
	}
	return r.Algorithm
}

type KeyStore interface {
	ListJWKSKeys(ctx context.Context, retiredAfter time.Time) ([]SigningKeyRecord, error)
	GetActiveKey(ctx context.Context, alg string) (*SigningKeyRecord, error)
	GetPendingKey(ctx context.Context, alg string) (*SigningKeyRecord, error)
	CreateKey(ctx context.Context, rec SigningKeyRecord) error
	ActivateKey(ctx context.Context, newKID, oldKID string, retiredAt time.Time) error
	WithRotationLock(ctx context.Context, alg string, fn func(context.Context) error) error
}

func GenerateKey(alg string) (crypto.Signer, []byte, error) {
	if alg == "" {
		alg = AlgRS256
	}
	switch alg {
	case AlgRS256:
		priv, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, nil, err
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		return priv, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), nil
	case AlgES384:
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, nil, err
		}
		return priv, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), nil
	case AlgMLDSA65:
		priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, nil, err
		}
		return priv, pem.EncodeToMemory(&pem.Block{Type: "ML-DSA-65 PRIVATE KEY", Bytes: priv.Bytes()}), nil
	default:
		return nil, nil, fmt.Errorf("oidcserver: unsupported signing algorithm %q", alg)
	}
}

func ParseSigningKey(rec SigningKeyRecord, box *auth.SecretBox) (crypto.Signer, error) {
	plain, err := decryptPrivateKey(rec.EncryptedPrivateKey, rec.KID, box)
	if err != nil {
		return nil, err
	}
	alg := rec.EffectiveAlgorithm()
	block, _ := pem.Decode([]byte(plain))
	if block == nil {
		if alg == AlgMLDSA65 && len(plain) == mldsa.PrivateKeySize {
			return mldsa.NewPrivateKey(mldsa.MLDSA65(), []byte(plain))
		}
		return nil, errors.New("oidcserver: invalid private key pem")
	}
	switch alg {
	case AlgMLDSA65:
		if block.Type != "ML-DSA-65 PRIVATE KEY" {
			return nil, fmt.Errorf("oidcserver: unexpected pem type %q for ML-DSA-65", block.Type)
		}
		return mldsa.NewPrivateKey(mldsa.MLDSA65(), block.Bytes)
	case AlgES384:
		keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := keyAny.(*ecdsa.PrivateKey)
		if !ok || priv.Curve != elliptic.P384() {
			return nil, errors.New("oidcserver: expected P-384 ECDSA private key")
		}
		return priv, nil
	case AlgRS256:
		if block.Type == "RSA PRIVATE KEY" {
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := keyAny.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("oidcserver: expected RSA private key")
		}
		return priv, nil
	default:
		return nil, fmt.Errorf("oidcserver: unsupported signing algorithm %q", alg)
	}
}

func BuildJWK(kid, alg string, pub crypto.PublicKey) (map[string]any, error) {
	if kid == "" {
		return nil, errors.New("oidcserver: jwk kid is required")
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if alg == "" {
			alg = AlgRS256
		}
		if alg != AlgRS256 {
			return nil, fmt.Errorf("oidcserver: RSA key cannot use algorithm %q", alg)
		}
		return map[string]any{
			"kty": "RSA",
			"use": "sig",
			"kid": kid,
			"alg": alg,
			"n":   base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
		}, nil
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P384() {
			return nil, errors.New("oidcserver: only P-384 ECDSA keys are supported")
		}
		if alg == "" {
			alg = AlgES384
		}
		if alg != AlgES384 {
			return nil, fmt.Errorf("oidcserver: ECDSA P-384 key cannot use algorithm %q", alg)
		}
		var xb, yb [48]byte
		k.X.FillBytes(xb[:])
		k.Y.FillBytes(yb[:])
		return map[string]any{
			"kty": "EC",
			"use": "sig",
			"kid": kid,
			"alg": alg,
			"crv": "P-384",
			"x":   base64.RawURLEncoding.EncodeToString(xb[:]),
			"y":   base64.RawURLEncoding.EncodeToString(yb[:]),
		}, nil
	case *mldsa.PublicKey:
		if k.Parameters() != mldsa.MLDSA65() {
			return nil, errors.New("oidcserver: only ML-DSA-65 keys are supported")
		}
		if alg == "" {
			alg = AlgMLDSA65
		}
		if alg != AlgMLDSA65 {
			return nil, fmt.Errorf("oidcserver: ML-DSA-65 key cannot use algorithm %q", alg)
		}
		return map[string]any{
			"kty": "AKP",
			"use": "sig",
			"kid": kid,
			"alg": alg,
			"pub": base64.RawURLEncoding.EncodeToString(k.Bytes()),
		}, nil
	default:
		return nil, fmt.Errorf("oidcserver: unsupported public key type %T", pub)
	}
}

func encryptPrivateKey(rawPEM []byte, kid string, box *auth.SecretBox) (string, error) {
	if box == nil {
		return string(rawPEM), nil
	}
	return box.Encrypt(string(rawPEM), []byte(kid))
}

func decryptPrivateKey(stored, kid string, box *auth.SecretBox) (string, error) {
	if box != nil {
		return box.Decrypt(stored, []byte(kid))
	}
	if strings.HasPrefix(stored, DefaultKeyPrefix) {
		return "", errors.New("oidcserver: private key is encrypted but SecretBox is not configured")
	}
	return stored, nil
}

func signingMethodForAlg(alg string) (jwt.SigningMethod, error) {
	switch alg {
	case "", AlgRS256:
		return jwt.SigningMethodRS256, nil
	case AlgES384:
		return jwt.SigningMethodES384, nil
	case AlgMLDSA65:
		return auth.SigningMethodMLDSA65, nil
	default:
		return nil, fmt.Errorf("oidcserver: unsupported signing algorithm %q", alg)
	}
}

func (s *Server) generateKeyRecord(alg string, now time.Time, active bool) (SigningKeyRecord, crypto.Signer, error) {
	if alg == "" {
		alg = AlgRS256
	}
	signer, rawPEM, err := GenerateKey(alg)
	if err != nil {
		return SigningKeyRecord{}, nil, err
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return SigningKeyRecord{}, nil, err
	}
	prefix := s.cfg.KeyIDPrefix
	if alg != AlgRS256 {
		prefix += strings.ToLower(alg) + "-"
	}
	kid := prefix + now.UTC().Format("20060102") + "-" + hex.EncodeToString(suffix[:])
	stored, err := encryptPrivateKey(rawPEM, kid, s.cfg.SecretBox)
	if err != nil {
		return SigningKeyRecord{}, nil, err
	}
	rec := SigningKeyRecord{
		KID:                 kid,
		Algorithm:           alg,
		EncryptedPrivateKey: stored,
		Active:              active,
		CreatedAt:           now.UTC(),
	}
	return rec, signer, nil
}

func (s *Server) getOrBootstrapSigningKey(ctx context.Context, alg string) (crypto.Signer, string, error) {
	if alg == "" {
		alg = AlgRS256
	}
	rec, err := s.cfg.KeyStore.GetActiveKey(ctx, alg)
	if err != nil && !errors.Is(err, ErrKeyNotFound) {
		return nil, "", err
	}
	if rec != nil {
		signer, err := ParseSigningKey(*rec, s.cfg.SecretBox)
		if err != nil {
			return nil, "", err
		}
		return signer, rec.KID, nil
	}

	var (
		signer crypto.Signer
		kid    string
	)
	err = s.cfg.KeyStore.WithRotationLock(ctx, alg, func(lockCtx context.Context) error {
		existing, err := s.cfg.KeyStore.GetActiveKey(lockCtx, alg)
		if err != nil && !errors.Is(err, ErrKeyNotFound) {
			return err
		}
		if existing != nil {
			parsed, err := ParseSigningKey(*existing, s.cfg.SecretBox)
			if err != nil {
				return err
			}
			signer, kid = parsed, existing.KID
			return nil
		}
		created, generated, err := s.generateKeyRecord(alg, s.now(), true)
		if err != nil {
			return err
		}
		if err := s.cfg.KeyStore.CreateKey(lockCtx, created); err != nil {
			return err
		}
		signer, kid = generated, created.KID
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return signer, kid, nil
}

func (s *Server) RotateKeys(ctx context.Context) error {
	for _, alg := range s.algs {
		if _, err := s.RotateAlgorithm(ctx, alg); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) RotateAlgorithm(ctx context.Context, alg string) (string, error) {
	if alg == "" {
		alg = AlgRS256
	}
	if _, err := signingMethodForAlg(alg); err != nil {
		return "", err
	}
	var changedKID string
	err := s.cfg.KeyStore.WithRotationLock(ctx, alg, func(lockCtx context.Context) error {
		now := s.now()
		active, err := s.cfg.KeyStore.GetActiveKey(lockCtx, alg)
		if err != nil && !errors.Is(err, ErrKeyNotFound) {
			return err
		}
		pending, err := s.cfg.KeyStore.GetPendingKey(lockCtx, alg)
		if err != nil && !errors.Is(err, ErrKeyNotFound) {
			return err
		}

		switch {
		case pending != nil && active == nil:
			if err := s.cfg.KeyStore.ActivateKey(lockCtx, pending.KID, "", now); err != nil {
				return err
			}
			changedKID = pending.KID
		case pending != nil && active != nil &&
			!now.Before(pending.CreatedAt.UTC().Add(s.cfg.KeyPublishLead)) &&
			!now.Before(active.CreatedAt.UTC().Add(s.cfg.KeyMaxAge)):
			if err := s.cfg.KeyStore.ActivateKey(lockCtx, pending.KID, active.KID, now); err != nil {
				return err
			}
			changedKID = pending.KID
		case active == nil:
			rec, _, err := s.generateKeyRecord(alg, now, true)
			if err != nil {
				return err
			}
			if err := s.cfg.KeyStore.CreateKey(lockCtx, rec); err != nil {
				return err
			}
			changedKID = rec.KID
		case pending == nil && !now.Before(active.CreatedAt.UTC().Add(s.cfg.KeyMaxAge-s.cfg.KeyPublishLead)):
			rec, _, err := s.generateKeyRecord(alg, now, false)
			if err != nil {
				return err
			}
			if err := s.cfg.KeyStore.CreateKey(lockCtx, rec); err != nil {
				return err
			}
			changedKID = rec.KID
		}
		return nil
	})
	return changedKID, err
}
