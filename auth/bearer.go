package auth

import (
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sevenitynet/octanox/model"
)

// BearerAuthenticator implements JWT Bearer token authentication.
type BearerAuthenticator struct {
	provider   UserProvider
	secret     []byte
	exp        int64
	signingAlg string
	verifyAlgs []string
}

// NewBearerAuthenticator creates a new BearerAuthenticator.
func NewBearerAuthenticator(provider UserProvider, secret string) *BearerAuthenticator {
	return &BearerAuthenticator{
		provider: provider,
		secret:   []byte(secret),
		exp:      86400, // Default 1 day
	}
}

// SetExp sets the expiration time for the token in seconds.
func (a *BearerAuthenticator) SetExp(exp int64) {
	a.exp = exp
}

// SetSigningAlg configures the symmetric HMAC algorithm for signing and optional transition verification algorithms.
func (a *BearerAuthenticator) SetSigningAlg(alg string, verifyAlgs ...string) *BearerAuthenticator {
	a.signingAlg = alg
	a.verifyAlgs = slices.Clone(verifyAlgs)
	return a
}

// Method returns the authentication method.
func (a *BearerAuthenticator) Method() AuthenticationMethod {
	return AuthenticationMethodBearer
}

// Authenticate extracts and validates the JWT Bearer token from the request.
func (a *BearerAuthenticator) Authenticate(c *gin.Context) (model.User, error) {
	token := c.GetHeader("Authorization")
	if token == "" || len(token) <= 7 || !strings.HasPrefix(token, "Bearer ") {
		return nil, nil
	}

	userID := a.extractToken(token[7:])
	if userID == nil {
		return nil, nil
	}

	user, err := a.provider.ProvideByID(*userID)
	if err != nil {
		return nil, err
	}

	return user, nil
}

// RegisterRoutes registers the login endpoint on the given router group.
func (a *BearerAuthenticator) RegisterRoutes(r *gin.RouterGroup) {
	r.POST("/login", a.login)
}

func (a *BearerAuthenticator) login(c *gin.Context) {
	username := c.PostForm("username")
	password := c.PostForm("password")

	if username == "" || password == "" {
		c.JSON(400, gin.H{"error": "missing username or password"})
		return
	}

	user, err := a.provider.ProvideByUserPass(username, password)
	if err != nil {
		panic(err)
	}

	if user == nil {
		c.JSON(401, gin.H{"error": "invalid username or password"})
		return
	}

	token, err := a.createToken(user)
	if err != nil {
		panic("octanox: failed to create token")
	}

	c.JSON(200, gin.H{
		"token": token,
		"exp":   a.exp,
	})
}

const (
	sessionJWTIssuer   = "Octanox Auth"
	sessionJWTAudience = "octanox"
)

func (a *BearerAuthenticator) createToken(user model.User) (string, error) {
	method, err := resolveHMACMethod(a.signingAlg)
	if err != nil {
		return "", err
	}
	if _, err := resolveHMACVerifyAlgs(a.signingAlg, a.verifyAlgs); err != nil {
		return "", err
	}
	currTime := time.Now().Unix()
	token := jwt.NewWithClaims(method, jwt.MapClaims{
		"iss": sessionJWTIssuer,
		"aud": sessionJWTAudience,
		"sub": user.ID(),
		"exp": time.Now().Add(time.Second * time.Duration(a.exp)).Unix(),
		"iat": currTime,
		"nbf": currTime,
		"jti": uuid.New().String(),
	})

	return token.SignedString(a.secret)
}

func (a *BearerAuthenticator) extractToken(tokenString string) *uuid.UUID {
	validAlgs, err := resolveHMACVerifyAlgs(a.signingAlg, a.verifyAlgs)
	if err != nil {
		return nil
	}
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (any, error) {
		return a.secret, nil
	},
		jwt.WithValidMethods(validAlgs),
		jwt.WithIssuer(sessionJWTIssuer),
		jwt.WithAudience(sessionJWTAudience),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		subStr, ok := claims["sub"].(string)
		if !ok {
			return nil
		}

		subject, err := uuid.Parse(subStr)
		if err != nil {
			return nil
		}

		return &subject
	}

	return nil
}
