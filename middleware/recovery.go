package middleware

import (
	"fmt"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/errors"
)

// EmitErrorFunc emits unhandled middleware errors; wired by the root octanox package.
var EmitErrorFunc func(error)

// EmitContextErrorFunc emits unhandled middleware errors with their Gin context; wired by the root octanox package.
var EmitContextErrorFunc func(*gin.Context, error)

// Recovery recovers from panics, writing FailedRequest statuses directly and emitting unexpected panics as 500s.
func Recovery() gin.HandlerFunc {
	return func(c *gin.Context) {
		defer func() {
			if err := recover(); err != nil {
				failedReq, ok := err.(errors.FailedRequest)
				if ok {
					c.JSON(failedReq.Status, gin.H{"error": failedReq.Message})
					return
				}

				wrappedErr := errors.Error(fmt.Errorf("internal REST Server Error: %v", err))
				if EmitErrorFunc != nil {
					EmitErrorFunc(wrappedErr)
				}
				if EmitContextErrorFunc != nil {
					EmitContextErrorFunc(c, wrappedErr)
				}

				c.JSON(500, gin.H{"error": "Internal Server Error"})
			}
		}()
		c.Next()
	}
}
