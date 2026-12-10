package webauthn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/sevenitynet/octanox/auth"
)

const (
	defaultStateTTL = 5 * time.Minute
	defaultProofTTL = 2 * time.Minute
)

var (
	ErrInvalidUserHandle       = errors.New("webauthn: invalid user handle")
	ErrUserHandleTooLong       = errors.New("webauthn: user handle exceeds 64 bytes")
	ErrCredentialAlreadyExists = errors.New("webauthn: credential already registered")
	ErrNoCredentials           = errors.New("webauthn: no active credentials for subject")
	ErrSubjectMismatch         = errors.New("webauthn: state subject mismatch")
)

// PQCCredentialParameters prefers FIPS 204 ML-DSA passkeys with stronger classical curves ahead of legacy fallbacks.
func PQCCredentialParameters() []protocol.CredentialParameter {
	return []protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA65},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA87},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgMLDSA44},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES384},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES512},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgPS256},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	}
}

func HashCredentialID(credID []byte) string {
	sum := sha256.Sum256(credID)
	return hex.EncodeToString(sum[:])
}

type CredentialRecord struct {
	ID               string
	Subject          string
	DisplayName      string
	CredentialIDHash string
	EncryptedData    string
	SignCount        uint32
	Algorithm        int
	Disabled         bool
}

type UserHandleResolver func(ctx context.Context, rawHandle []byte) (subject string, legacyHint string, err error)

// UUIDHandleResolver accepts raw 16-byte UUID handles and legacy 36-byte UUID strings.
func UUIDHandleResolver(_ context.Context, rawHandle []byte) (string, string, error) {
	if len(rawHandle) == 16 {
		return formatUUIDBytes(rawHandle), "", nil
	}
	if len(rawHandle) == 36 {
		if b, ok := parseUUIDBytes(string(rawHandle)); ok {
			return formatUUIDBytes(b), "", nil
		}
	}
	return "", "", ErrInvalidUserHandle
}

type Store interface {
	HasCredentialIDHash(ctx context.Context, credIDHash string) (bool, error)
	CreateCredential(ctx context.Context, rec CredentialRecord) error
	LoadCredentialsForAssertion(ctx context.Context, subject, legacyHint string) ([]CredentialRecord, error)
	UpdateCredentialAfterAssertion(ctx context.Context, rec CredentialRecord) error
	DisableCredential(ctx context.Context, rec CredentialRecord) error
}

type Config struct {
	RPDisplayName      string
	RPID               string
	RPOrigins          []string
	StateStore         auth.OAuthStateStore
	SecretBox          *auth.SecretBox
	Store              Store
	UserHandleResolver UserHandleResolver
	RegisterUV         protocol.UserVerificationRequirement
	LoginUV            protocol.UserVerificationRequirement
	TwoFactorUV        protocol.UserVerificationRequirement
	StateTTL           time.Duration
	ProofTTL           time.Duration
	Audit              auth.AuditSink
	Now                func() time.Time
}

type AssertionResult struct {
	Subject          string
	CredentialIDHash string
	UserVerified     bool
}

type Service struct {
	cfg Config
	wa  *webauthn.WebAuthn
}

var _ auth.MFAVerifier = (*Service)(nil)

func NewService(cfg Config) (*Service, error) {
	if cfg.RPDisplayName == "" {
		return nil, errors.New("webauthn: RPDisplayName is required")
	}
	if cfg.RPID == "" {
		return nil, errors.New("webauthn: RPID is required")
	}
	if len(cfg.RPOrigins) == 0 {
		return nil, errors.New("webauthn: at least one RPOrigin is required")
	}
	if cfg.StateStore == nil {
		return nil, errors.New("webauthn: StateStore is required")
	}
	if cfg.Store == nil {
		return nil, errors.New("webauthn: Store is required")
	}
	if cfg.UserHandleResolver == nil {
		cfg.UserHandleResolver = UUIDHandleResolver
	}
	if cfg.RegisterUV == "" {
		cfg.RegisterUV = protocol.VerificationRequired
	}
	if cfg.LoginUV == "" {
		cfg.LoginUV = protocol.VerificationRequired
	}
	if cfg.TwoFactorUV == "" {
		cfg.TwoFactorUV = protocol.VerificationPreferred
	}
	if cfg.StateTTL <= 0 {
		cfg.StateTTL = defaultStateTTL
	}
	if cfg.ProofTTL <= 0 {
		cfg.ProofTTL = defaultProofTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	// Ignore unsolicited client extension outputs so authenticators volunteering unused extensions do not fail ceremonies.
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName:                     cfg.RPDisplayName,
		RPID:                              cfg.RPID,
		RPOrigins:                         cfg.RPOrigins,
		ExtensionsUnsolicitedOutputPolicy: protocol.UnsolicitedOutputPolicyIgnore,
	})
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, wa: wa}, nil
}

type ceremonyUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (u *ceremonyUser) WebAuthnID() []byte                         { return u.id }
func (u *ceremonyUser) WebAuthnName() string                       { return u.name }
func (u *ceremonyUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *ceremonyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type ceremonyState struct {
	Subject     string                `json:"subject,omitempty"`
	UserName    string                `json:"user_name,omitempty"`
	DisplayName string                `json:"display_name,omitempty"`
	UserHandle  []byte                `json:"user_handle,omitempty"`
	Session     *webauthn.SessionData `json:"session"`
	ExpiresAt   time.Time             `json:"expires_at"`
}

type proofState struct {
	Subject   string    `json:"subject"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Service) now() time.Time {
	return s.cfg.Now().UTC()
}

func (s *Service) BeginRegistration(ctx context.Context, subject, userName, displayName string, userHandle []byte) (string, *protocol.CredentialCreation, error) {
	if subject == "" {
		return "", nil, errors.New("webauthn: subject is required")
	}
	if userName == "" {
		userName = subject
	}
	if displayName == "" {
		displayName = userName
	}
	handle := slices.Clone(userHandle)
	if len(handle) == 0 {
		handle = defaultUserHandle(subject)
	}
	if len(handle) < protocol.MinimumUserHandleLength {
		return "", nil, ErrInvalidUserHandle
	}
	if len(handle) > protocol.MaximumUserHandleLength {
		return "", nil, ErrUserHandleTooLong
	}

	// Best-effort exclusion load so a corrupt row cannot block recovery registration; FinishRegistration still rejects duplicates.
	var excludeList []protocol.CredentialDescriptor
	if records, err := s.cfg.Store.LoadCredentialsForAssertion(ctx, subject, ""); err == nil {
		existing, _ := s.decryptActiveCredentials(ctx, subject, records)
		excludeList = make([]protocol.CredentialDescriptor, 0, len(existing))
		for _, cred := range existing {
			if len(cred.ID) == 0 {
				continue
			}
			excludeList = append(excludeList, protocol.CredentialDescriptor{
				Type:         protocol.PublicKeyCredentialType,
				CredentialID: slices.Clone(cred.ID),
				Transport:    slices.Clone(cred.Transport),
			})
		}
	}

	user := &ceremonyUser{
		id:          handle,
		name:        userName,
		displayName: displayName,
	}
	// Apply AuthenticatorSelection before ResidentKeyRequirement so UV is preserved alongside resident key flags.
	regOpts := []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: s.cfg.RegisterUV,
		}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithCredentialParameters(PQCCredentialParameters()),
	}
	if len(excludeList) > 0 {
		regOpts = append(regOpts, webauthn.WithExclusions(excludeList))
	}
	options, session, err := s.wa.BeginRegistration(user, regOpts...)
	if err != nil {
		return "", nil, err
	}

	state, err := s.saveCeremony(ctx, "wa:reg:", ceremonyState{
		Subject:     subject,
		UserName:    userName,
		DisplayName: displayName,
		UserHandle:  handle,
		Session:     session,
		ExpiresAt:   s.now().Add(s.cfg.StateTTL),
	})
	if err != nil {
		return "", nil, err
	}
	return state, options, nil
}

func (s *Service) FinishRegistration(ctx context.Context, state, requestSubject string, resp *protocol.ParsedCredentialCreationData) (*CredentialRecord, error) {
	if state == "" || requestSubject == "" || resp == nil {
		return nil, auth.ErrStateInvalid
	}
	entry, err := s.popCeremony(ctx, "wa:reg:"+state)
	if err != nil {
		return nil, err
	}
	if entry.Subject == "" || subtle.ConstantTimeCompare([]byte(entry.Subject), []byte(requestSubject)) != 1 {
		return nil, ErrSubjectMismatch
	}

	user := &ceremonyUser{
		id:          entry.UserHandle,
		name:        entry.UserName,
		displayName: entry.DisplayName,
	}
	cred, err := s.wa.CreateCredential(user, *entry.Session, resp)
	if err != nil {
		return nil, err
	}

	credIDHash := HashCredentialID(cred.ID)
	exists, err := s.cfg.Store.HasCredentialIDHash(ctx, credIDHash)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, ErrCredentialAlreadyExists
	}

	encData, err := s.marshalAndEncryptCredential(cred)
	if err != nil {
		return nil, err
	}
	rec := CredentialRecord{
		Subject:          entry.Subject,
		DisplayName:      entry.DisplayName,
		CredentialIDHash: credIDHash,
		EncryptedData:    encData,
		SignCount:        cred.Authenticator.SignCount,
		Algorithm:        parseCOSEAlgorithm(cred.PublicKey),
		Disabled:         false,
	}
	if err := s.cfg.Store.CreateCredential(ctx, rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Service) BeginDiscoverableLogin(ctx context.Context) (string, *protocol.CredentialAssertion, error) {
	options, session, err := s.wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(s.cfg.LoginUV),
	)
	if err != nil {
		return "", nil, err
	}
	state, err := s.saveCeremony(ctx, "wa:login:", ceremonyState{
		Session:   session,
		ExpiresAt: s.now().Add(s.cfg.StateTTL),
	})
	if err != nil {
		return "", nil, err
	}
	return state, options, nil
}

func (s *Service) FinishDiscoverableLogin(ctx context.Context, state string, resp *protocol.ParsedCredentialAssertionData) (*AssertionResult, error) {
	if state == "" || resp == nil {
		return nil, auth.ErrStateInvalid
	}
	entry, err := s.popCeremony(ctx, "wa:login:"+state)
	if err != nil {
		return nil, err
	}
	if len(entry.Session.UserID) != 0 {
		return nil, auth.ErrStateInvalid
	}
	if len(resp.Response.UserHandle) == 0 {
		return nil, ErrInvalidUserHandle
	}

	subject, legacyHint, err := s.cfg.UserHandleResolver(ctx, resp.Response.UserHandle)
	if err != nil || subject == "" {
		return nil, ErrInvalidUserHandle
	}

	records, err := s.cfg.Store.LoadCredentialsForAssertion(ctx, subject, legacyHint)
	if err != nil {
		return nil, err
	}
	allowed, byHash := s.decryptActiveCredentials(ctx, subject, records)
	if len(allowed) == 0 {
		return nil, ErrNoCredentials
	}

	updated, err := s.wa.ValidateDiscoverableLogin(
		func(rawID, userHandle []byte) (webauthn.User, error) {
			rec, ok := byHash[HashCredentialID(rawID)]
			if !ok {
				return nil, ErrNoCredentials
			}
			// Echo exact rawHandle bytes because go-webauthn verifies bytes.Equal(userHandle, user.WebAuthnID()).
			return &ceremonyUser{
				id:          slices.Clone(userHandle),
				name:        rec.DisplayName,
				displayName: rec.DisplayName,
				credentials: allowed,
			}, nil
		},
		*entry.Session,
		resp,
	)
	if err != nil {
		return nil, err
	}

	rec, err := s.persistAssertionResult(ctx, subject, updated, byHash)
	if err != nil {
		return nil, err
	}
	// Read UV from this ceremony's authenticator data; go-webauthn keeps Credential.Flags.UserVerified sticky across assertions.
	return &AssertionResult{
		Subject:          subject,
		CredentialIDHash: rec.CredentialIDHash,
		UserVerified:     resp.Response.AuthenticatorData.Flags.HasUserVerified(),
	}, nil
}

func (s *Service) Begin2FA(ctx context.Context, subject string) (string, *protocol.CredentialAssertion, error) {
	if subject == "" {
		return "", nil, errors.New("webauthn: subject is required")
	}
	records, err := s.cfg.Store.LoadCredentialsForAssertion(ctx, subject, "")
	if err != nil {
		return "", nil, err
	}
	allowed, _ := s.decryptActiveCredentials(ctx, subject, records)
	if len(allowed) == 0 {
		return "", nil, ErrNoCredentials
	}

	handle := defaultUserHandle(subject)
	if len(handle) > protocol.MaximumUserHandleLength {
		return "", nil, ErrUserHandleTooLong
	}
	displayName := records[0].DisplayName
	if displayName == "" {
		displayName = subject
	}
	holder := &ceremonyUser{
		id:          handle,
		name:        displayName,
		displayName: displayName,
		credentials: allowed,
	}
	options, session, err := s.wa.BeginLogin(
		holder,
		webauthn.WithUserVerification(s.cfg.TwoFactorUV),
	)
	if err != nil {
		return "", nil, err
	}
	state, err := s.saveCeremony(ctx, "wa:2fa:", ceremonyState{
		Subject:    subject,
		UserHandle: handle,
		Session:    session,
		ExpiresAt:  s.now().Add(s.cfg.StateTTL),
	})
	if err != nil {
		return "", nil, err
	}
	return state, options, nil
}

func (s *Service) Finish2FA(ctx context.Context, state, expectedSubject string, resp *protocol.ParsedCredentialAssertionData) (string, error) {
	if state == "" || expectedSubject == "" || resp == nil {
		return "", auth.ErrStateInvalid
	}
	entry, err := s.popCeremony(ctx, "wa:2fa:"+state)
	if err != nil {
		return "", err
	}
	if entry.Subject == "" || subtle.ConstantTimeCompare([]byte(entry.Subject), []byte(expectedSubject)) != 1 {
		return "", ErrSubjectMismatch
	}

	records, err := s.cfg.Store.LoadCredentialsForAssertion(ctx, expectedSubject, "")
	if err != nil {
		return "", err
	}
	allowed, byHash := s.decryptActiveCredentials(ctx, expectedSubject, records)
	if len(allowed) == 0 {
		return "", ErrNoCredentials
	}

	session := *entry.Session
	handle := entry.UserHandle
	if len(resp.Response.UserHandle) > 0 && !bytes.Equal(resp.Response.UserHandle, session.UserID) {
		resolvedSubject, _, rErr := s.cfg.UserHandleResolver(ctx, resp.Response.UserHandle)
		if rErr != nil || subtle.ConstantTimeCompare([]byte(resolvedSubject), []byte(expectedSubject)) != 1 {
			return "", ErrSubjectMismatch
		}
		handle = slices.Clone(resp.Response.UserHandle)
		session.UserID = handle
	}

	holder := &ceremonyUser{
		id:          handle,
		name:        expectedSubject,
		displayName: expectedSubject,
		credentials: allowed,
	}
	updated, err := s.wa.ValidateLogin(holder, session, resp)
	if err != nil {
		return "", err
	}
	if _, err := s.persistAssertionResult(ctx, expectedSubject, updated, byHash); err != nil {
		return "", err
	}

	proofToken, err := randomHex(32)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(proofState{
		Subject:   expectedSubject,
		ExpiresAt: s.now().Add(s.cfg.ProofTTL),
	})
	if err != nil {
		return "", err
	}
	if err := s.cfg.StateStore.Set(ctx, "wa:2fa-proof:"+proofToken, string(raw), s.cfg.ProofTTL); err != nil {
		return "", err
	}
	return proofToken, nil
}

func (s *Service) Verify(ctx context.Context, subject string, factor auth.MFAFactor) error {
	token := strings.TrimSpace(factor.Code)
	if token == "" {
		token = strings.TrimSpace(factor.Proof)
	}
	if subject == "" || token == "" {
		return auth.ErrMFAInvalid
	}
	raw, err := s.cfg.StateStore.Pop(ctx, "wa:2fa-proof:"+token)
	if err != nil {
		return auth.ErrMFAInvalid.Wrap(err)
	}
	if raw == "" {
		return auth.ErrMFAInvalid
	}
	var entry proofState
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return auth.ErrMFAInvalid
	}
	if s.now().After(entry.ExpiresAt) {
		return auth.ErrMFAInvalid
	}
	if subtle.ConstantTimeCompare([]byte(entry.Subject), []byte(subject)) != 1 {
		return auth.ErrMFAInvalid
	}
	return nil
}

func (s *Service) saveCeremony(ctx context.Context, prefix string, st ceremonyState) (string, error) {
	state, err := randomHex(32)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	if err := s.cfg.StateStore.Set(ctx, prefix+state, string(raw), s.cfg.StateTTL); err != nil {
		return "", err
	}
	return state, nil
}

func (s *Service) popCeremony(ctx context.Context, key string) (*ceremonyState, error) {
	raw, err := s.cfg.StateStore.Pop(ctx, key)
	if err != nil {
		return nil, err
	}
	if raw == "" {
		return nil, auth.ErrStateInvalid
	}
	var entry ceremonyState
	if err := json.Unmarshal([]byte(raw), &entry); err != nil {
		return nil, auth.ErrStateInvalid
	}
	if entry.Session == nil || s.now().After(entry.ExpiresAt) {
		return nil, auth.ErrStateInvalid
	}
	return &entry, nil
}

func (s *Service) decryptActiveCredentials(ctx context.Context, subject string, records []CredentialRecord) ([]webauthn.Credential, map[string]CredentialRecord) {
	allowed := make([]webauthn.Credential, 0, len(records))
	byHash := make(map[string]CredentialRecord, len(records))
	for _, rec := range records {
		if rec.Disabled || rec.EncryptedData == "" {
			continue
		}
		plain := rec.EncryptedData
		if s.cfg.SecretBox != nil {
			dec, err := s.cfg.SecretBox.Decrypt(rec.EncryptedData)
			if err != nil {
				auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
					Type:      auth.AuditCredentialCorrupt,
					Timestamp: s.now(),
					Subject:   subject,
					Method:    "webauthn",
					Reason:    "decrypt_failed",
					Meta: map[string]any{
						"credential_id":      rec.ID,
						"credential_id_hash": rec.CredentialIDHash,
					},
				})
				continue
			}
			plain = dec
		}
		var cred webauthn.Credential
		if err := json.Unmarshal([]byte(plain), &cred); err != nil {
			auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
				Type:      auth.AuditCredentialCorrupt,
				Timestamp: s.now(),
				Subject:   subject,
				Method:    "webauthn",
				Reason:    "unmarshal_failed",
				Meta: map[string]any{
					"credential_id":      rec.ID,
					"credential_id_hash": rec.CredentialIDHash,
				},
			})
			continue
		}
		if rec.SignCount > cred.Authenticator.SignCount {
			cred.Authenticator.SignCount = rec.SignCount
		}
		hash := HashCredentialID(cred.ID)
		if rec.CredentialIDHash == "" {
			rec.CredentialIDHash = hash
		}
		allowed = append(allowed, cred)
		byHash[hash] = rec
	}
	return allowed, byHash
}

func (s *Service) persistAssertionResult(ctx context.Context, subject string, updated *webauthn.Credential, byHash map[string]CredentialRecord) (CredentialRecord, error) {
	hash := HashCredentialID(updated.ID)
	rec, ok := byHash[hash]
	if !ok {
		return CredentialRecord{}, ErrNoCredentials
	}
	if updated.Authenticator.CloneWarning {
		rec.Disabled = true
		disableErr := s.cfg.Store.DisableCredential(ctx, rec)
		auth.EmitAudit(ctx, s.cfg.Audit, auth.AuditEvent{
			Type:      auth.AuditCredentialCloned,
			Timestamp: s.now(),
			Subject:   subject,
			Method:    "webauthn",
			Meta:      map[string]any{"credential_id_hash": rec.CredentialIDHash},
		})
		if disableErr != nil {
			return CredentialRecord{}, auth.ErrCredentialCloned.Wrap(disableErr)
		}
		return CredentialRecord{}, auth.ErrCredentialCloned
	}
	encData, err := s.marshalAndEncryptCredential(updated)
	if err != nil {
		return CredentialRecord{}, err
	}
	rec.EncryptedData = encData
	rec.SignCount = updated.Authenticator.SignCount
	if err := s.cfg.Store.UpdateCredentialAfterAssertion(ctx, rec); err != nil {
		return CredentialRecord{}, err
	}
	return rec, nil
}

func (s *Service) marshalAndEncryptCredential(cred *webauthn.Credential) (string, error) {
	raw, err := json.Marshal(cred)
	if err != nil {
		return "", err
	}
	if s.cfg.SecretBox == nil {
		return string(raw), nil
	}
	return s.cfg.SecretBox.Encrypt(string(raw))
}

func defaultUserHandle(subject string) []byte {
	if b, ok := parseUUIDBytes(subject); ok {
		return b
	}
	return []byte(subject)
}

func parseUUIDBytes(s string) ([]byte, bool) {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return nil, false
	}
	var compact [32]byte
	copy(compact[0:8], s[0:8])
	copy(compact[8:12], s[9:13])
	copy(compact[12:16], s[14:18])
	copy(compact[16:20], s[19:23])
	copy(compact[20:32], s[24:36])
	out := make([]byte, 16)
	if _, err := hex.Decode(out, compact[:]); err != nil {
		return nil, false
	}
	return out, true
}

func formatUUIDBytes(b []byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

func parseCOSEAlgorithm(pubKey []byte) int {
	parsed, err := webauthncose.ParsePublicKey(pubKey)
	if err != nil {
		return 0
	}
	switch k := parsed.(type) {
	case webauthncose.EC2PublicKeyData:
		return int(k.Algorithm)
	case webauthncose.RSAPublicKeyData:
		return int(k.Algorithm)
	case webauthncose.OKPPublicKeyData:
		return int(k.Algorithm)
	case webauthncose.AKPPublicKeyData:
		return int(k.Algorithm)
	case webauthncose.PublicKeyData:
		return int(k.Algorithm)
	default:
		return 0
	}
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
