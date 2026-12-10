package middleware

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/errors"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func resetGlobals() {
	EmitErrorFunc = nil
	EmitContextErrorFunc = nil
}

// --- CORS Tests ---

func TestCORS_AllowAll(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "*")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://example.com")

	cors(c)

	origin := w.Header().Get("Access-Control-Allow-Origin")
	if origin != "https://example.com" {
		t.Errorf("expected origin https://example.com, got %s", origin)
	}

	if w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Error("expected Allow-Credentials: true")
	}
}

func TestCORS_ExtraHeaders(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "*")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")
	savedAllow, savedExpose := corsAllowHeaders, corsExposeHeaders
	defer func() { corsAllowHeaders, corsExposeHeaders = savedAllow, savedExpose }()

	ExtraCORSHeaders([]string{"X-Custom-One", "X-Custom-Two"}, []string{"X-Trace-Id"})
	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://example.com")

	cors(c)

	if got := w.Header().Get("Access-Control-Allow-Headers"); got != "Authorization, Content-Type, Baggage, Accept, Sentry-Trace, X-Custom-One, X-Custom-Two" {
		t.Errorf("unexpected Allow-Headers: %q", got)
	}
	if got := w.Header().Get("Access-Control-Expose-Headers"); got != "Authorization, Content-Type, X-Trace-Id" {
		t.Errorf("unexpected Expose-Headers: %q", got)
	}
}

func TestCORS_AllowedOrigin(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://allowed.com")

	cors(c)

	if origin := w.Header().Get("Access-Control-Allow-Origin"); origin != "https://allowed.com" {
		t.Errorf("expected echoed origin https://allowed.com, got %q", origin)
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Error("expected Allow-Credentials: true for allowed origin")
	}
}

func TestCORS_DisallowedOrigin(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://other.com")

	cors(c)

	if origin := w.Header().Get("Access-Control-Allow-Origin"); origin != "" {
		t.Errorf("expected no Allow-Origin for disallowed origin, got %q", origin)
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Error("expected no Allow-Credentials for disallowed origin")
	}
}

func TestCORS_MultipleOrigins(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://a.com, https://b.com ,https://c.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://b.com")

	cors(c)

	if origin := w.Header().Get("Access-Control-Allow-Origin"); origin != "https://b.com" {
		t.Errorf("expected echoed origin https://b.com, got %q", origin)
	}
}

func TestCORS_VaryOriginAlwaysPresent(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://other.com")

	cors(c)

	if vary := w.Header().Get("Vary"); vary != "Origin" {
		t.Errorf("expected Vary: Origin even for disallowed origin, got %q", vary)
	}
}

func TestCORS_PreflightBeforeAuth(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodOptions, "/test", nil)
	c.Request.Header.Set("Origin", "https://allowed.com")

	cors(c)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for preflight, got %d", w.Code)
	}
	if !c.IsAborted() {
		t.Error("expected preflight to abort before downstream handlers")
	}
	if origin := w.Header().Get("Access-Control-Allow-Origin"); origin != "https://allowed.com" {
		t.Errorf("expected preflight to echo allowed origin, got %q", origin)
	}
}

func TestCORS_Headers(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "*")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	cors(c)

	methods := w.Header().Get("Access-Control-Allow-Methods")
	if methods == "" {
		t.Error("expected Allow-Methods header")
	}

	headers := w.Header().Get("Access-Control-Allow-Headers")
	if headers == "" {
		t.Error("expected Allow-Headers header")
	}

	expose := w.Header().Get("Access-Control-Expose-Headers")
	if expose == "" {
		t.Error("expected Expose-Headers header")
	}
}

func TestCORS_NegativeOrigins(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	for _, origin := range []string{
		"http://allowed.com",       // scheme mismatch
		"https://allowed.com:8443", // port mismatch
		"https://allowed.com.evil", // suffix
		"https://evilallowed.com",  // substring/prefix
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
		c.Request.Header.Set("Origin", origin)

		cors(c)

		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("origin %q must not be allowed, got ACAO %q", origin, got)
		}
	}
}

func TestCORS_PreflightAbortsBeforeDownstream(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	downstreamRan := false
	engine := gin.New()
	engine.Use(CORS())
	engine.Use(func(c *gin.Context) { downstreamRan = true; c.AbortWithStatus(http.StatusUnauthorized) })
	engine.Any("/x", func(c *gin.Context) { c.Status(http.StatusOK) })

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "/x", nil)
	req.Header.Set("Origin", "https://allowed.com")
	engine.ServeHTTP(w, req)

	if downstreamRan {
		t.Error("downstream auth middleware ran during OPTIONS preflight")
	}
	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for preflight, got %d", w.Code)
	}

	downstreamRan = false
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/x", nil)
	req2.Header.Set("Origin", "https://allowed.com")
	engine.ServeHTTP(w2, req2)

	if !downstreamRan {
		t.Error("downstream middleware should run for a non-preflight request")
	}
}

func TestCORS_PreservesExistingVary(t *testing.T) {
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://allowed.com")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Writer.Header().Set("Vary", "Accept-Encoding")
	c.Request.Header.Set("Origin", "https://allowed.com")

	cors(c)

	vary := strings.Join(w.Header().Values("Vary"), ", ")
	if !strings.Contains(vary, "Accept-Encoding") {
		t.Errorf("pre-existing Vary value dropped, got %q", vary)
	}
	if !strings.Contains(vary, "Origin") {
		t.Errorf("Vary: Origin not added, got %q", vary)
	}
}

// --- Recovery Tests ---

func TestRecovery_NoPanic(t *testing.T) {
	resetGlobals()

	recovery := Recovery()

	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	engine.GET("/test", recovery, func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	engine.ServeHTTP(w, c.Request)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestRecovery_GenericPanic(t *testing.T) {
	resetGlobals()

	var emittedError error
	EmitErrorFunc = func(err error) {
		emittedError = err
	}

	recovery := Recovery()

	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	engine.GET("/test", recovery, func(c *gin.Context) {
		panic("something went wrong")
	})

	engine.ServeHTTP(w, c.Request)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}

	if emittedError == nil {
		t.Error("expected error to be emitted")
	}
}

func TestRecovery_ErrorPanic(t *testing.T) {
	resetGlobals()

	var emittedError error
	EmitErrorFunc = func(err error) {
		emittedError = err
	}

	recovery := Recovery()

	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	engine.GET("/test", recovery, func(c *gin.Context) {
		panic(errors.FailedRequest{Status: 404, Message: "not found"})
	})

	engine.ServeHTTP(w, c.Request)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}

	// FailedRequest should not emit error
	if emittedError != nil {
		t.Error("expected no error emission for FailedRequest")
	}
}

// --- ErrorCollector Tests ---

func TestErrorCollector_NoErrors(t *testing.T) {
	resetGlobals()

	var emittedError error
	EmitErrorFunc = func(err error) {
		emittedError = err
	}

	collector := ErrorCollector()

	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	engine.GET("/test", collector, func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	engine.ServeHTTP(w, c.Request)

	if emittedError != nil {
		t.Error("expected no error emission when no errors")
	}
}

func TestErrorCollector_WithErrors(t *testing.T) {
	resetGlobals()

	var emittedError error
	EmitErrorFunc = func(err error) {
		emittedError = err
	}

	collector := ErrorCollector()

	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	engine.GET("/test", collector, func(c *gin.Context) {
		_ = c.Error(&gin.Error{Err: http.ErrAbortHandler, Type: gin.ErrorTypePrivate})
		c.JSON(200, gin.H{"status": "ok"})
	})

	engine.ServeHTTP(w, c.Request)

	if emittedError == nil {
		t.Error("expected error to be emitted")
	}
}

func TestErrorCollector_NoEmitFunc(t *testing.T) {
	resetGlobals()
	EmitErrorFunc = nil

	collector := ErrorCollector()

	w := httptest.NewRecorder()
	c, engine := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	engine.GET("/test", collector, func(c *gin.Context) {
		_ = c.Error(&gin.Error{Err: http.ErrAbortHandler, Type: gin.ErrorTypePrivate})
		c.JSON(200, gin.H{"status": "ok"})
	})

	// Should not panic even without EmitErrorFunc
	engine.ServeHTTP(w, c.Request)
}

func TestCORS_ReleaseModeWildcardNeverAllowsCredentials(t *testing.T) {
	origMode := gin.Mode()
	defer gin.SetMode(origMode)
	gin.SetMode(gin.ReleaseMode)

	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "*")
	defer os.Unsetenv("NOX__CORS_ALLOWED_ORIGINS")

	cors := CORS()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c.Request.Header.Set("Origin", "https://evil.example.com")
	cors(c)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected wildcard ACAO '*' in release mode, got %q", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("release mode wildcard CORS must never send Allow-Credentials, got %q", got)
	}

	// Explicit allowlist in release mode still allows credentials for matched origins.
	os.Setenv("NOX__CORS_ALLOWED_ORIGINS", "https://app.example.com")
	cors2 := CORS()
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	c2.Request.Header.Set("Origin", "https://app.example.com")
	cors2(c2)

	if got := w2.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("expected explicit origin in release mode, got %q", got)
	}
	if got := w2.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("expected Allow-Credentials=true for explicit origin, got %q", got)
	}
}

func TestScrubHeaders(t *testing.T) {
	sensitiveHeadersMu.Lock()
	saved := make(map[string]struct{}, len(sensitiveHeaders))
	for k := range sensitiveHeaders {
		saved[k] = struct{}{}
	}
	sensitiveHeadersMu.Unlock()
	defer func() {
		sensitiveHeadersMu.Lock()
		sensitiveHeaders = saved
		sensitiveHeadersMu.Unlock()
	}()

	in := http.Header{
		"Authorization":       {"Bearer secret"},
		"Proxy-Authorization": {"Basic proxy"},
		"Cookie":              {"session=abc"},
		"Set-Cookie":          {"session=xyz"},
		"X-Api-Key":           {"k1"},
		"X-Custom-Global":     {"g1"},
		"X-Custom-Call":       {"c1"},
		"Content-Type":        {"application/json"},
		"X-Request-Id":        {"req-123"},
	}

	if IsSensitiveHeader("X-Custom-Global") {
		t.Fatal("X-Custom-Global should not be sensitive by default")
	}
	ExtraSensitiveHeaders([]string{"X-Custom-Global"})

	out := ScrubHeaders(in, "X-Custom-Call")
	for _, sensitive := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Custom-Global"} {
		if !IsSensitiveHeader(sensitive) {
			t.Errorf("expected IsSensitiveHeader(%q) == true", sensitive)
		}
		if out.Get(sensitive) != "" {
			t.Errorf("expected %s to be stripped from ScrubHeaders output", sensitive)
		}
	}
	if out.Get("X-Custom-Call") != "" {
		t.Error("expected per-call extra sensitive header X-Custom-Call to be stripped")
	}
	if IsSensitiveHeader("X-Custom-Call") {
		t.Error("per-call extra header must not mutate global sensitiveHeaders")
	}
	if out.Get("Content-Type") != "application/json" || out.Get("X-Request-Id") != "req-123" {
		t.Fatalf("non-sensitive headers were not preserved: %+v", out)
	}
	if in.Get("Authorization") != "Bearer secret" {
		t.Fatal("ScrubHeaders must not mutate input headers")
	}
}

func TestErrorCollector_Skips4xxAndEmits5xxWithContext(t *testing.T) {
	resetGlobals()
	defer resetGlobals()

	var plainErrs []error
	var ctxPaths []string
	EmitErrorFunc = func(err error) { plainErrs = append(plainErrs, err) }
	EmitContextErrorFunc = func(c *gin.Context, _ error) { ctxPaths = append(ctxPaths, c.Request.URL.Path) }

	engine := gin.New()
	engine.Use(Recovery())
	engine.Use(ErrorCollector())
	engine.GET("/client-err", func(c *gin.Context) {
		_ = c.Error(http.ErrAbortHandler)
		c.JSON(http.StatusBadRequest, gin.H{"error": "bad"})
	})
	engine.GET("/server-err", func(c *gin.Context) {
		_ = c.Error(http.ErrAbortHandler)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "boom"})
	})
	engine.GET("/panic", func(_ *gin.Context) {
		panic("kaboom")
	})

	w1 := httptest.NewRecorder()
	engine.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/client-err", nil))
	if len(plainErrs) != 0 || len(ctxPaths) != 0 {
		t.Fatalf("expected 4xx Gin errors skipped, got plain=%d ctx=%v", len(plainErrs), ctxPaths)
	}

	w2 := httptest.NewRecorder()
	engine.ServeHTTP(w2, httptest.NewRequest(http.MethodGet, "/server-err", nil))
	if len(plainErrs) != 1 || len(ctxPaths) != 1 || ctxPaths[0] != "/server-err" {
		t.Fatalf("expected 5xx emitted to both handlers, got plain=%d ctx=%v", len(plainErrs), ctxPaths)
	}

	w3 := httptest.NewRecorder()
	engine.ServeHTTP(w3, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if len(plainErrs) != 2 || len(ctxPaths) != 2 || ctxPaths[1] != "/panic" {
		t.Fatalf("expected panic emitted to both handlers, got plain=%d ctx=%v", len(plainErrs), ctxPaths)
	}
}
