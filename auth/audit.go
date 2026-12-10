package auth

import (
	"context"
	"time"
)

const (
	AuditLoginSuccess       = "login_success"
	AuditLoginFailed        = "login_failed"
	AuditMFAFailed          = "mfa_failed"
	AuditMFASuccess         = "mfa_success"
	AuditRefreshReuse       = "refresh_reuse"
	AuditSessionRevoked     = "session_revoked"
	AuditSessionsRevokedAll = "sessions_revoked_all"
	AuditReauthSuccess      = "reauth_success"
	AuditDeviceApproved     = "device_approved"
	AuditCredentialCloned   = "credential_cloned"
	AuditCredentialCorrupt  = "credential_corrupt"
	AuditPasswordChanged    = "password_changed"
	AuditSocialLinked       = "social_linked"
)

type AuditEvent struct {
	Type         string
	Timestamp    time.Time
	Subject      string
	ActorSubject string
	SessionID    string
	SessionType  string
	Method       string
	IP           string
	Reason       string
	Meta         map[string]any
}

type AuditSink func(ctx context.Context, event AuditEvent)

type clientIPContextKey struct{}

func WithClientIP(ctx context.Context, ip string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, clientIPContextKey{}, ip)
}

func ClientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ip, _ := ctx.Value(clientIPContextKey{}).(string)
	return ip
}

func EmitAudit(ctx context.Context, sink AuditSink, event AuditEvent) {
	if sink == nil {
		return
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.IP == "" {
		event.IP = ClientIPFromContext(ctx)
	}
	sink(ctx, event)
}
