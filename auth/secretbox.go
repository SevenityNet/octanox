package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

type SecretBox struct {
	prefix               string
	primary              cipher.AEAD
	previous             []cipher.AEAD
	AllowPlaintextLegacy bool
}

func NewSecretBox(prefix string, primaryKey []byte, previousKeys [][]byte) (*SecretBox, error) {
	if len(primaryKey) != 32 {
		return nil, fmt.Errorf("secretbox: primary key must be 32 bytes for AES-256-GCM, got %d", len(primaryKey))
	}
	primary, err := newAESGCM(primaryKey)
	if err != nil {
		return nil, err
	}
	previous := make([]cipher.AEAD, 0, len(previousKeys))
	for i, k := range previousKeys {
		if len(k) != 16 && len(k) != 24 && len(k) != 32 {
			return nil, fmt.Errorf("secretbox: previous key %d must be 16, 24, or 32 bytes, got %d", i, len(k))
		}
		aead, err := newAESGCM(k)
		if err != nil {
			return nil, err
		}
		previous = append(previous, aead)
	}
	return &SecretBox{
		prefix:   prefix,
		primary:  primary,
		previous: previous,
	}, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ParseEnvKey parses a raw 32-byte ASCII key first to match live OTP_ENC_KEY/FIDO_ENC_KEY values, then standard base64.
func ParseEnvKey(raw string, allowLegacySizes bool) ([]byte, error) {
	if raw == "" {
		return nil, errors.New("secretbox: empty key")
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	trimmed := strings.TrimSpace(raw)
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		if len(decoded) == 32 || (allowLegacySizes && (len(decoded) == 16 || len(decoded) == 24)) {
			return decoded, nil
		}
	}
	if allowLegacySizes && (len(raw) == 16 || len(raw) == 24) {
		return []byte(raw), nil
	}
	return nil, errors.New("secretbox: key must be 32 raw bytes or valid base64 of an allowed AES key size")
}

func (b *SecretBox) IsEncrypted(stored string) bool {
	if b.prefix == "" {
		return stored != ""
	}
	return strings.HasPrefix(stored, b.prefix)
}

func (b *SecretBox) Encrypt(plaintext string, aad ...[]byte) (string, error) {
	nonce := make([]byte, b.primary.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("secretbox: nonce generation failed: %w", err)
	}
	sealed := b.primary.Seal(nonce, nonce, []byte(plaintext), joinAAD(aad))
	return b.prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (b *SecretBox) Decrypt(stored string, aad ...[]byte) (string, error) {
	if !b.IsEncrypted(stored) {
		if b.AllowPlaintextLegacy {
			return stored, nil
		}
		return "", errors.New("secretbox: value is not encrypted with expected prefix")
	}
	payload := strings.TrimPrefix(stored, b.prefix)
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("secretbox: invalid base64 payload: %w", err)
	}
	additionalData := joinAAD(aad)
	if pt, ok := openWithAEAD(b.primary, raw, additionalData); ok {
		return pt, nil
	}
	for _, aead := range b.previous {
		if pt, ok := openWithAEAD(aead, raw, additionalData); ok {
			return pt, nil
		}
	}
	return "", errors.New("secretbox: decryption failed with all configured keys")
}

func openWithAEAD(aead cipher.AEAD, raw, aad []byte) (string, bool) {
	ns := aead.NonceSize()
	if len(raw) < ns {
		return "", false
	}
	pt, err := aead.Open(nil, raw[:ns], raw[ns:], aad)
	if err != nil {
		return "", false
	}
	return string(pt), true
}

func joinAAD(aad [][]byte) []byte {
	if len(aad) == 0 {
		return nil
	}
	if len(aad) == 1 {
		return aad[0]
	}
	return bytes.Join(aad, nil)
}
