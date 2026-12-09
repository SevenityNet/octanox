package totp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"math/big"
	"strings"

	"github.com/sevenitynet/octanox/auth"
)

const (
	backupCodeHashPrefix = "bch:v1:"
	backupCodeLength     = 8
	backupCodeCharset    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

var backupCharsetLen = big.NewInt(int64(len(backupCodeCharset)))

func GenerateBackupCodes(n int) ([]string, error) {
	if n <= 0 {
		return nil, nil
	}
	codes := make([]string, n)
	buf := make([]byte, backupCodeLength)
	for i := range n {
		for j := range backupCodeLength {
			idx, err := rand.Int(rand.Reader, backupCharsetLen)
			if err != nil {
				return nil, err
			}
			buf[j] = backupCodeCharset[idx.Int64()]
		}
		codes[i] = string(buf)
	}
	return codes, nil
}

// HashBackupCode returns a per-code salted SHA-256 digest compatible with live bch:v1 rows.
func HashBackupCode(code string) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	saltHex := hex.EncodeToString(salt[:])
	sum := sha256.Sum256([]byte(saltHex + ":" + code))
	return backupCodeHashPrefix + saltHex + ":" + hex.EncodeToString(sum[:]), nil
}

func VerifyBackupCode(stored, candidate string, legacyBox *auth.SecretBox) bool {
	if stored == "" || candidate == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(stored, backupCodeHashPrefix); ok {
		saltHex, wantHex, ok := strings.Cut(rest, ":")
		if !ok || saltHex == "" || wantHex == "" {
			return false
		}
		sum := sha256.Sum256([]byte(saltHex + ":" + candidate))
		gotHex := hex.EncodeToString(sum[:])
		return subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) == 1
	}
	code := stored
	if legacyBox != nil {
		dec, err := legacyBox.Decrypt(stored)
		if err != nil {
			return false
		}
		code = dec
	}
	return code != "" && subtle.ConstantTimeCompare([]byte(code), []byte(candidate)) == 1
}
