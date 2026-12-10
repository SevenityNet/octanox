package middleware

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
)

// ErrorCollector collects Gin context errors and emits non-4xx failures to the error handlers.
func ErrorCollector() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()

		if len(c.Errors) > 0 {
			status := c.Writer.Status()
			if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
				return
			}
			err := fmt.Errorf("gin error: %s", c.Errors.String())
			if EmitErrorFunc != nil {
				EmitErrorFunc(err)
			}
			if EmitContextErrorFunc != nil {
				EmitContextErrorFunc(c, err)
			}
		}
	}
}
