package auth

import (
	"crypto/mldsa"
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// SigningMethodMLDSA implements jwt.SigningMethod for RFC 9964 ML-DSA JWS algorithms.
type SigningMethodMLDSA struct {
	alg    string
	params mldsa.Parameters
}

var (
	SigningMethodMLDSA44 = &SigningMethodMLDSA{alg: "ML-DSA-44", params: mldsa.MLDSA44()}
	SigningMethodMLDSA65 = &SigningMethodMLDSA{alg: "ML-DSA-65", params: mldsa.MLDSA65()}
	SigningMethodMLDSA87 = &SigningMethodMLDSA{alg: "ML-DSA-87", params: mldsa.MLDSA87()}
)

func init() {
	for _, m := range []*SigningMethodMLDSA{SigningMethodMLDSA44, SigningMethodMLDSA65, SigningMethodMLDSA87} {
		method := m
		jwt.RegisterSigningMethod(method.alg, func() jwt.SigningMethod { return method })
	}
}

func (m *SigningMethodMLDSA) Alg() string { return m.alg }

func (m *SigningMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok || pk == nil {
		return jwt.ErrInvalidKeyType
	}
	if pk.Equal(&mldsa.PublicKey{}) || pk.Parameters() != m.params {
		return jwt.ErrInvalidKey
	}
	if err := mldsa.Verify(pk, []byte(signingString), sig, nil); err != nil {
		return errors.Join(jwt.ErrSignatureInvalid, err)
	}
	return nil
}

func (m *SigningMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok || sk == nil {
		return nil, jwt.ErrInvalidKeyType
	}
	if sk.Equal(&mldsa.PrivateKey{}) || sk.PublicKey().Parameters() != m.params {
		return nil, jwt.ErrInvalidKey
	}
	return sk.Sign(nil, []byte(signingString), nil)
}
