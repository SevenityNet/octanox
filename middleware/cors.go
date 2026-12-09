package middleware

import (
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

var corsAllowHeaders = "Authorization, Content-Type, Baggage, Accept, Sentry-Trace"
var corsExposeHeaders = "Authorization, Content-Type"

// ExtraCORSHeaders appends app-specific headers to the default allow/expose lists; call before serving.
func ExtraCORSHeaders(allow []string, expose []string) {
	if len(allow) > 0 {
		corsAllowHeaders += ", " + strings.Join(allow, ", ")
	}
	if len(expose) > 0 {
		corsExposeHeaders += ", " + strings.Join(expose, ", ")
	}
}

// CORS handles CORS headers; allowed origins come from NOX__CORS_ALLOWED_ORIGINS (comma-separated).
func CORS() gin.HandlerFunc {
	var allowed []string
	wildcard := false
	for _, o := range strings.Split(os.Getenv("NOX__CORS_ALLOWED_ORIGINS"), ",") {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if o == "*" {
			wildcard = true
			continue
		}
		allowed = append(allowed, o)
	}

	return func(c *gin.Context) {
		origin := c.Request.Header.Get("Origin")
		// Response varies by Origin, so caches must key on it even when no match is found.
		c.Writer.Header().Add("Vary", "Origin")

		allowOrigin := ""
		allowCredentials := false
		for _, o := range allowed {
			if o == origin {
				allowOrigin = origin
				allowCredentials = true
				break
			}
		}
		if allowOrigin == "" && wildcard {
			if gin.Mode() == gin.ReleaseMode {
				// Release mode never combines wildcard CORS with credentials.
				allowOrigin = "*"
			} else if origin != "" {
				// Local dev keeps reflecting origin with credentials when NOX__CORS_ALLOWED_ORIGINS=*.
				allowOrigin = origin
				allowCredentials = true
			}
		}

		if allowOrigin != "" {
			c.Writer.Header().Set("Access-Control-Allow-Origin", allowOrigin)
			if allowCredentials {
				c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}

		c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, PATCH, POST, PUT, DELETE, OPTIONS")
		c.Writer.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
		c.Writer.Header().Set("Access-Control-Expose-Headers", corsExposeHeaders)

		// Answer preflight here, before any downstream auth middleware could reject it.
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(200)
			return
		}

		c.Next()
	}
}
