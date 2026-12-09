package auth

import (
	"slices"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/model"
)

type principalContextKey struct{}

// Principal holds the authenticated identity attached to a request context without colliding with app entity methods.
type Principal struct {
	Subject      string
	SessionID    string
	SessionType  string
	AuthTime     time.Time
	AMR          []string
	Impersonator string
	Roles        []string
	Claims       map[string]any
	Extra        any
}

func (p *Principal) HasRole(role string) bool {
	if p == nil {
		return false
	}
	return slices.Contains(p.Roles, role)
}

func WithPrincipal(c *gin.Context, p *Principal) {
	if c == nil {
		return
	}
	c.Set(principalContextKey{}, p)
}

func PrincipalFromContext(c *gin.Context) (*Principal, bool) {
	if c == nil {
		return nil, false
	}
	v, ok := c.Get(principalContextKey{})
	if !ok {
		return nil, false
	}
	p, ok := v.(*Principal)
	return p, ok && p != nil
}

// PrincipalUser adapts a Principal to model.User so SubRouter routes keep working unchanged.
type PrincipalUser struct {
	Principal *Principal
	userID    uuid.UUID
}

func NewPrincipalUser(p *Principal) *PrincipalUser {
	if p == nil {
		return nil
	}
	id, _ := uuid.Parse(p.Subject)
	return &PrincipalUser{
		Principal: p,
		userID:    id,
	}
}

func (u *PrincipalUser) ID() uuid.UUID {
	if u == nil {
		return uuid.UUID{}
	}
	return u.userID
}

func (u *PrincipalUser) HasRole(role string) bool {
	if u == nil {
		return false
	}
	return u.Principal.HasRole(role)
}

func PrincipalFromModelUser(u model.User) *Principal {
	if u == nil {
		return nil
	}
	if pu, ok := u.(*PrincipalUser); ok {
		return pu.Principal
	}
	return &Principal{
		Subject: u.ID().String(),
		Extra:   u,
	}
}
