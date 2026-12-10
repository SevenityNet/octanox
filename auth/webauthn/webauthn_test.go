package webauthn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/sevenitynet/octanox/auth"
)

type memoryWebAuthnStore struct {
	mu          sync.Mutex
	records     []CredentialRecord
	disableCall int
	loadErr     error
}

func (s *memoryWebAuthnStore) HasCredentialIDHash(_ context.Context, credIDHash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.CredentialIDHash == credIDHash {
			return true, nil
		}
	}
	return false, nil
}

func (s *memoryWebAuthnStore) CreateCredential(_ context.Context, rec CredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.ID == "" {
		rec.ID = rec.CredentialIDHash
	}
	s.records = append(s.records, rec)
	return nil
}

func (s *memoryWebAuthnStore) LoadCredentialsForAssertion(_ context.Context, subject, legacyHint string) ([]CredentialRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	var out []CredentialRecord
	for _, r := range s.records {
		if r.Subject != subject {
			continue
		}
		if legacyHint != "" && r.DisplayName != legacyHint {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *memoryWebAuthnStore) UpdateCredentialAfterAssertion(_ context.Context, rec CredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.records {
		if s.records[i].CredentialIDHash == rec.CredentialIDHash {
			s.records[i] = rec
			return nil
		}
	}
	return ErrNoCredentials
}

func (s *memoryWebAuthnStore) DisableCredential(_ context.Context, rec CredentialRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.disableCall++
	for i := range s.records {
		if s.records[i].CredentialIDHash == rec.CredentialIDHash {
			s.records[i].Disabled = true
			return nil
		}
	}
	return ErrNoCredentials
}

type virtualAuthenticator struct {
	rpID       string
	origin     string
	credID     []byte
	userHandle []byte
	priv       *ecdsa.PrivateKey
}

func newVirtualAuthenticator(t *testing.T, rpID, origin string, credID, userHandle []byte) *virtualAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return &virtualAuthenticator{
		rpID:       rpID,
		origin:     origin,
		credID:     credID,
		userHandle: userHandle,
		priv:       priv,
	}
}

func (a *virtualAuthenticator) makeCreationResponse(t *testing.T, challenge protocol.URLEncodedBase64, signCount uint32, uv bool) *protocol.ParsedCredentialCreationData {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challenge.String(),
		"origin":    a.origin,
	})
	var flags byte = 0x41
	if uv {
		flags |= 0x04
	}
	rpHash := sha256.Sum256([]byte(a.rpID))
	coseKey := encodeES256COSEKey(&a.priv.PublicKey)

	authData := make([]byte, 0, 37+16+2+len(a.credID)+len(coseKey))
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, signCount)
	authData = append(authData, make([]byte, 16)...)
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.credID)))
	authData = append(authData, a.credID...)
	authData = append(authData, coseKey...)

	attObj := encodeNoneAttestationObject(authData)
	idB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	body, _ := json.Marshal(map[string]any{
		"id":    idB64,
		"rawId": idB64,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
	})
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		t.Fatalf("ParseCredentialCreationResponseBytes: %v", err)
	}
	return parsed
}

func (a *virtualAuthenticator) makeAssertionResponse(t *testing.T, challenge protocol.URLEncodedBase64, signCount uint32, uv bool) *protocol.ParsedCredentialAssertionData {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challenge.String(),
		"origin":    a.origin,
	})
	var flags byte = 0x01
	if uv {
		flags |= 0x04
	}
	rpHash := sha256.Sum256([]byte(a.rpID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	authData = binary.BigEndian.AppendUint32(authData, signCount)

	cdHash := sha256.Sum256(clientData)
	signedPayload := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}

	idB64 := base64.RawURLEncoding.EncodeToString(a.credID)
	respMap := map[string]any{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(a.userHandle) > 0 {
		respMap["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}
	body, _ := json.Marshal(map[string]any{
		"id":       idB64,
		"rawId":    idB64,
		"type":     "public-key",
		"response": respMap,
	})
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		t.Fatalf("ParseCredentialRequestResponseBytes: %v", err)
	}
	return parsed
}

func encodeES256COSEKey(pub *ecdsa.PublicKey) []byte {
	var x, y [32]byte
	pub.X.FillBytes(x[:])
	pub.Y.FillBytes(y[:])
	out := []byte{
		0xa5,
		0x01, 0x02,
		0x03, 0x26,
		0x20, 0x01,
		0x21, 0x58, 0x20,
	}
	out = append(out, x[:]...)
	out = append(out, 0x22, 0x58, 0x20)
	out = append(out, y[:]...)
	return out
}

func encodeNoneAttestationObject(authData []byte) []byte {
	out := []byte{
		0xa3,
		0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e',
		0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0,
		0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a',
	}
	switch {
	case len(authData) < 24:
		out = append(out, byte(0x40+len(authData)))
	case len(authData) < 256:
		out = append(out, 0x58, byte(len(authData)))
	default:
		out = append(out, 0x59)
		out = binary.BigEndian.AppendUint16(out, uint16(len(authData)))
	}
	return append(out, authData...)
}

func mustFidoBox(t *testing.T) *auth.SecretBox {
	t.Helper()
	box, err := auth.NewSecretBox("fenc:", []byte("fedcba9876543210fedcba9876543210"), nil)
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	return box
}

func TestRegistration_OptionsHijackDuplicateAndHandleLimit(t *testing.T) {
	ctx := context.Background()
	store := &memoryWebAuthnStore{}
	box := mustFidoBox(t)
	svc, err := NewService(Config{
		RPDisplayName: "MTN",
		RPID:          "example.com",
		RPOrigins:     []string{"https://example.com"},
		StateStore:    auth.NewMemoryStateStore(),
		SecretBox:     box,
		Store:         store,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Enforce 64-byte user handle limit.
	if _, _, err := svc.BeginRegistration(ctx, "user-1", "alice", "Alice", make([]byte, 65)); !errors.Is(err, ErrUserHandleTooLong) {
		t.Fatalf("expected ErrUserHandleTooLong, got %v", err)
	}

	const subjectUUID = "550e8400-e29b-41d4-a716-446655440000"
	state, opts, err := svc.BeginRegistration(ctx, subjectUUID, "alice@example.com", "My Key", nil)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	var rawUserID []byte
	switch v := opts.Response.User.ID.(type) {
	case protocol.URLEncodedBase64:
		rawUserID = []byte(v)
	case []byte:
		rawUserID = v
	default:
		t.Fatalf("unexpected User.ID type %T", opts.Response.User.ID)
	}
	if len(rawUserID) != 16 {
		t.Fatalf("expected 16-byte raw UUID handle, got %d bytes", len(rawUserID))
	}
	if opts.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatalf("expected RegisterUV required, got %q", opts.Response.AuthenticatorSelection.UserVerification)
	}
	if opts.Response.AuthenticatorSelection.ResidentKey != protocol.ResidentKeyRequirementRequired {
		t.Fatalf("expected resident key required, got %q", opts.Response.AuthenticatorSelection.ResidentKey)
	}

	va := newVirtualAuthenticator(t, "example.com", "https://example.com", []byte("cred-id-0001"), rawUserID)
	creationResp := va.makeCreationResponse(t, opts.Response.Challenge, 1, true)

	// Hijacked registration state with a different subject must be rejected and consumed.
	if _, err := svc.FinishRegistration(ctx, state, "other-subject", creationResp); !errors.Is(err, ErrSubjectMismatch) {
		t.Fatalf("expected ErrSubjectMismatch, got %v", err)
	}
	if _, err := svc.FinishRegistration(ctx, state, subjectUUID, creationResp); !errors.Is(err, auth.ErrStateInvalid) {
		t.Fatalf("expected consumed state to return ErrStateInvalid, got %v", err)
	}

	// Clean registration succeeds and encrypts credential JSON.
	state2, opts2, err := svc.BeginRegistration(ctx, subjectUUID, "alice@example.com", "My Key", nil)
	if err != nil {
		t.Fatalf("BeginRegistration 2: %v", err)
	}
	rec, err := svc.FinishRegistration(ctx, state2, subjectUUID, va.makeCreationResponse(t, opts2.Response.Challenge, 1, true))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	if !box.IsEncrypted(rec.EncryptedData) || rec.CredentialIDHash != HashCredentialID(va.credID) {
		t.Fatalf("unexpected saved credential record: %+v", rec)
	}
	if rec.Algorithm != int(webauthncose.AlgES256) {
		t.Fatalf("expected Algorithm=%d (ES256), got %d", webauthncose.AlgES256, rec.Algorithm)
	}

	// Duplicate credential ID registration must be rejected (insert-only).
	state3, opts3, _ := svc.BeginRegistration(ctx, subjectUUID, "alice@example.com", "Dup Key", nil)
	if _, err := svc.FinishRegistration(ctx, state3, subjectUUID, va.makeCreationResponse(t, opts3.Response.Challenge, 1, true)); !errors.Is(err, ErrCredentialAlreadyExists) {
		t.Fatalf("expected ErrCredentialAlreadyExists, got %v", err)
	}
}

func TestDiscoverableLogin_LegacyHandleUVAndCloneDisable(t *testing.T) {
	ctx := context.Background()
	store := &memoryWebAuthnStore{}
	box := mustFidoBox(t)
	var audits []auth.AuditEvent

	legacyResolver := func(_ context.Context, rawHandle []byte) (string, string, error) {
		if sub, hint, err := UUIDHandleResolver(ctx, rawHandle); err == nil {
			return sub, hint, nil
		}
		sub, display, ok := strings.Cut(string(rawHandle), ":")
		if !ok || sub == "" || display == "" {
			return "", "", ErrInvalidUserHandle
		}
		return sub, display, nil
	}

	svc, err := NewService(Config{
		RPDisplayName:      "MTN",
		RPID:               "example.com",
		RPOrigins:          []string{"https://example.com"},
		StateStore:         auth.NewMemoryStateStore(),
		SecretBox:          box,
		Store:              store,
		UserHandleResolver: legacyResolver,
		LoginUV:            protocol.VerificationPreferred,
		Audit:              func(_ context.Context, e auth.AuditEvent) { audits = append(audits, e) },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	const subjectUUID = "550e8400-e29b-41d4-a716-446655440000"
	legacyHandle := []byte(subjectUUID + ":YubiKey")
	regState, regOpts, err := svc.BeginRegistration(ctx, subjectUUID, "alice", "YubiKey", legacyHandle)
	if err != nil {
		t.Fatalf("BeginRegistration legacy: %v", err)
	}
	va := newVirtualAuthenticator(t, "example.com", "https://example.com", []byte("cred-legacy-1"), legacyHandle)
	if _, err := svc.FinishRegistration(ctx, regState, subjectUUID, va.makeCreationResponse(t, regOpts.Response.Challenge, 5, true)); err != nil {
		t.Fatalf("FinishRegistration legacy: %v", err)
	}

	// Assertion with UV=true echoes legacyHandle, advances SignCount to 6, and reports UserVerified=true.
	loginState1, loginOpts1, err := svc.BeginDiscoverableLogin(ctx)
	if err != nil {
		t.Fatalf("BeginDiscoverableLogin 1: %v", err)
	}
	res1, err := svc.FinishDiscoverableLogin(ctx, loginState1, va.makeAssertionResponse(t, loginOpts1.Response.Challenge, 6, true))
	if err != nil {
		t.Fatalf("FinishDiscoverableLogin 1: %v", err)
	}
	if res1.Subject != subjectUUID || !res1.UserVerified || store.records[0].SignCount != 6 {
		t.Fatalf("unexpected assertion 1: res=%+v signCount=%d", res1, store.records[0].SignCount)
	}

	// Touch-only assertion (UV=false) under LoginUV=preferred must report UserVerified=false even though credential was registered with UV=true.
	loginState2, loginOpts2, _ := svc.BeginDiscoverableLogin(ctx)
	res2, err := svc.FinishDiscoverableLogin(ctx, loginState2, va.makeAssertionResponse(t, loginOpts2.Response.Challenge, 7, false))
	if err != nil {
		t.Fatalf("FinishDiscoverableLogin 2: %v", err)
	}
	if res2.UserVerified || store.records[0].SignCount != 7 {
		t.Fatalf("expected UserVerified=false and signCount=7, got res=%+v signCount=%d", res2, store.records[0].SignCount)
	}

	// Cloned counter (<= 7) must disable credential, emit AuditCredentialCloned, and return auth.ErrCredentialCloned.
	loginState3, loginOpts3, _ := svc.BeginDiscoverableLogin(ctx)
	_, err = svc.FinishDiscoverableLogin(ctx, loginState3, va.makeAssertionResponse(t, loginOpts3.Response.Challenge, 7, true))
	if !errors.Is(err, auth.ErrCredentialCloned) {
		t.Fatalf("expected auth.ErrCredentialCloned, got %v", err)
	}
	if !store.records[0].Disabled || store.disableCall != 1 {
		t.Fatalf("expected credential disabled once, got disabled=%v calls=%d", store.records[0].Disabled, store.disableCall)
	}
	if len(audits) != 1 || audits[0].Type != auth.AuditCredentialCloned || audits[0].Subject != subjectUUID {
		t.Fatalf("expected AuditCredentialCloned event, got %+v", audits)
	}

	// Subsequent login with the disabled credential must be rejected.
	loginState4, loginOpts4, _ := svc.BeginDiscoverableLogin(ctx)
	if _, err := svc.FinishDiscoverableLogin(ctx, loginState4, va.makeAssertionResponse(t, loginOpts4.Response.Challenge, 8, true)); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("expected ErrNoCredentials after clone disable, got %v", err)
	}
}

func TestTwoFactorAndMFAVerifierProof(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	store := &memoryWebAuthnStore{}
	stateStore := auth.NewMemoryStateStore()
	svc, err := NewService(Config{
		RPDisplayName: "MTN AI",
		RPID:          "example.com",
		RPOrigins:     []string{"https://example.com"},
		StateStore:    stateStore,
		SecretBox:     mustFidoBox(t),
		Store:         store,
		ProofTTL:      2 * time.Minute,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Register credential with legacy 36-byte UUID string handle (mtnai-backend format).
	const subjectUUID = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"
	legacy36Handle := []byte(subjectUUID)
	regState, regOpts, err := svc.BeginRegistration(ctx, subjectUUID, "teams@example.com", "TouchID", legacy36Handle)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	va := newVirtualAuthenticator(t, "example.com", "https://example.com", []byte("cred-2fa-1"), legacy36Handle)
	if _, err := svc.FinishRegistration(ctx, regState, subjectUUID, va.makeCreationResponse(t, regOpts.Response.Challenge, 1, true)); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	// Begin2FA + Finish2FA succeeds even when authenticator echoes legacy 36-byte UUID handle.
	state2fa, opts2fa, err := svc.Begin2FA(ctx, subjectUUID)
	if err != nil {
		t.Fatalf("Begin2FA: %v", err)
	}
	if opts2fa.Response.UserVerification != protocol.VerificationPreferred {
		t.Fatalf("expected default TwoFactorUV preferred, got %q", opts2fa.Response.UserVerification)
	}
	proof, err := svc.Finish2FA(ctx, state2fa, subjectUUID, va.makeAssertionResponse(t, opts2fa.Response.Challenge, 2, false))
	if err != nil {
		t.Fatalf("Finish2FA: %v", err)
	}
	if store.records[0].SignCount != 2 {
		t.Fatalf("expected SignCount advanced to 2, got %d", store.records[0].SignCount)
	}

	// MFAVerifier accepts the proof once for the owning subject, then rejects replay.
	if err := svc.Verify(ctx, subjectUUID, auth.MFAFactor{Method: "webauthn_proof", Code: proof}); err != nil {
		t.Fatalf("Verify proof: %v", err)
	}
	if err := svc.Verify(ctx, subjectUUID, auth.MFAFactor{Method: "webauthn_proof", Code: proof}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected replayed proof rejected with ErrMFAInvalid, got %v", err)
	}

	// Wrong subject and expired proof both fail closed.
	state2fa2, opts2fa2, _ := svc.Begin2FA(ctx, subjectUUID)
	proof2, err := svc.Finish2FA(ctx, state2fa2, subjectUUID, va.makeAssertionResponse(t, opts2fa2.Response.Challenge, 3, false))
	if err != nil {
		t.Fatalf("Finish2FA 2: %v", err)
	}
	if err := svc.Verify(ctx, "different-subject", auth.MFAFactor{Method: "webauthn_proof", Code: proof2}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected wrong-subject proof rejected, got %v", err)
	}

	state2fa3, opts2fa3, _ := svc.Begin2FA(ctx, subjectUUID)
	proof3, err := svc.Finish2FA(ctx, state2fa3, subjectUUID, va.makeAssertionResponse(t, opts2fa3.Response.Challenge, 4, false))
	if err != nil {
		t.Fatalf("Finish2FA 3: %v", err)
	}
	now = now.Add(3 * time.Minute)
	if err := svc.Verify(ctx, subjectUUID, auth.MFAFactor{Method: "webauthn_proof", Code: proof3}); !errors.Is(err, auth.ErrMFAInvalid) {
		t.Fatalf("expected expired proof rejected, got %v", err)
	}
}

func TestBeginRegistrationExcludesExistingAndSkipsCorruptCredentials(t *testing.T) {
	ctx := context.Background()
	store := &memoryWebAuthnStore{}
	box := mustFidoBox(t)
	var audits []auth.AuditEvent
	svc, err := NewService(Config{
		RPDisplayName: "MTN",
		RPID:          "example.com",
		RPOrigins:     []string{"https://example.com"},
		StateStore:    auth.NewMemoryStateStore(),
		SecretBox:     box,
		Store:         store,
		Audit:         func(_ context.Context, e auth.AuditEvent) { audits = append(audits, e) },
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	const subjectUUID = "550e8400-e29b-41d4-a716-446655440000"
	state1, opts1, err := svc.BeginRegistration(ctx, subjectUUID, "alice@example.com", "Key 1", nil)
	if err != nil {
		t.Fatalf("BeginRegistration 1: %v", err)
	}
	if len(opts1.Response.CredentialExcludeList) != 0 {
		t.Fatalf("expected empty excludeCredentials initially, got %d", len(opts1.Response.CredentialExcludeList))
	}
	handle := defaultUserHandle(subjectUUID)
	va := newVirtualAuthenticator(t, "example.com", "https://example.com", []byte("cred-valid-1"), handle)
	if _, err := svc.FinishRegistration(ctx, state1, subjectUUID, va.makeCreationResponse(t, opts1.Response.Challenge, 1, true)); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}

	// Inject two corrupt records (bad ciphertext + valid ciphertext with broken JSON) alongside the valid credential.
	badJSONEnc, _ := box.Encrypt("{not-json")
	store.records = append(store.records,
		CredentialRecord{ID: "corrupt-decrypt", Subject: subjectUUID, CredentialIDHash: "hash-corrupt-1", EncryptedData: "fenc:corrupted"},
		CredentialRecord{ID: "corrupt-json", Subject: subjectUUID, CredentialIDHash: "hash-corrupt-2", EncryptedData: badJSONEnc},
	)

	// Second registration skips corrupt records, audits both, and includes the valid credential in excludeCredentials.
	_, opts2, err := svc.BeginRegistration(ctx, subjectUUID, "alice@example.com", "Key 2", nil)
	if err != nil {
		t.Fatalf("BeginRegistration 2: %v", err)
	}
	if len(opts2.Response.CredentialExcludeList) != 1 || !bytes.Equal(opts2.Response.CredentialExcludeList[0].CredentialID, va.credID) {
		t.Fatalf("expected valid credential in excludeCredentials, got %+v", opts2.Response.CredentialExcludeList)
	}
	if len(audits) != 2 || audits[0].Type != auth.AuditCredentialCorrupt || audits[0].Reason != "decrypt_failed" || audits[1].Type != auth.AuditCredentialCorrupt || audits[1].Reason != "unmarshal_failed" {
		t.Fatalf("expected 2 AuditCredentialCorrupt events, got %+v", audits)
	}

	// Discoverable login still succeeds with the valid sibling credential despite corrupt rows.
	loginState, loginOpts, err := svc.BeginDiscoverableLogin(ctx)
	if err != nil {
		t.Fatalf("BeginDiscoverableLogin: %v", err)
	}
	res, err := svc.FinishDiscoverableLogin(ctx, loginState, va.makeAssertionResponse(t, loginOpts.Response.Challenge, 2, true))
	if err != nil || res.Subject != subjectUUID {
		t.Fatalf("expected valid sibling login to succeed, got res=%+v err=%v", res, err)
	}

	// Store load failure during BeginRegistration must not block recovery registration.
	store.loadErr = errors.New("corrupt row in legacy store")
	defer func() { store.loadErr = nil }()
	_, opts3, err := svc.BeginRegistration(ctx, subjectUUID, "alice@example.com", "Recovery Key", nil)
	if err != nil {
		t.Fatalf("expected BeginRegistration to succeed despite load error, got %v", err)
	}
	if len(opts3.Response.CredentialExcludeList) != 0 {
		t.Fatalf("expected empty excludeCredentials on load error, got %d", len(opts3.Response.CredentialExcludeList))
	}
}
