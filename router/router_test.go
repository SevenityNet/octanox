package router

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/auth"
	"github.com/sevenitynet/octanox/ctx"
	"github.com/sevenitynet/octanox/model"
	"github.com/sevenitynet/octanox/request"
)

// Mock user for testing
type mockUser struct {
	id    uuid.UUID
	roles []string
}

func (m *mockUser) ID() uuid.UUID { return m.id }
func (m *mockUser) HasRole(r string) bool {
	for _, role := range m.roles {
		if role == r {
			return true
		}
	}
	return false
}

func init() {
	gin.SetMode(gin.TestMode)
}

func resetGlobals() {
	IsDryRunFunc = nil
	AddRouteFunc = nil
	HasAuthenticatorFunc = nil
	AuthenticateFunc = nil
	SerializeFunc = nil
	ErrorWriterFunc = nil
}

// --- DetectHTTPMethod Tests ---

type getReq struct{ request.GetRequest }
type postReq struct{ request.PostRequest }
type putReq struct{ request.PutRequest }
type deleteReq struct{ request.DeleteRequest }
type patchReq struct{ request.PatchRequest }
type optionsReq struct{ request.OptionsRequest }
type headReq struct{ request.HeadRequest }
type traceReq struct{ request.TraceRequest }

func TestDetectHTTPMethod(t *testing.T) {
	tests := []struct {
		name     string
		reqType  reflect.Type
		expected string
	}{
		{"GET", reflect.TypeOf(getReq{}), http.MethodGet},
		{"POST", reflect.TypeOf(postReq{}), http.MethodPost},
		{"PUT", reflect.TypeOf(putReq{}), http.MethodPut},
		{"DELETE", reflect.TypeOf(deleteReq{}), http.MethodDelete},
		{"PATCH", reflect.TypeOf(patchReq{}), http.MethodPatch},
		{"OPTIONS", reflect.TypeOf(optionsReq{}), http.MethodOptions},
		{"HEAD", reflect.TypeOf(headReq{}), http.MethodHead},
		{"TRACE", reflect.TypeOf(traceReq{}), http.MethodTrace},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := DetectHTTPMethod(tt.reqType)
			if method != tt.expected {
				t.Errorf("expected %s, got %s", tt.expected, method)
			}
		})
	}
}

func TestDetectHTTPMethod_NoEmbedded(t *testing.T) {
	type invalidReq struct {
		Name string
	}

	defer func() {
		if recover() == nil {
			t.Error("expected panic for request without embedded method type")
		}
	}()

	DetectHTTPMethod(reflect.TypeOf(invalidReq{}))
}

// --- SubRouter Tests ---

func TestNewSubRouter(t *testing.T) {
	engine := gin.New()
	sr := NewSubRouter(&engine.RouterGroup)

	if sr == nil {
		t.Fatal("expected non-nil SubRouter")
	}
	if sr.Gin() != &engine.RouterGroup {
		t.Error("expected Gin() to return the router group")
	}
}

func TestSubRouter_Router(t *testing.T) {
	engine := gin.New()
	sr := NewSubRouter(&engine.RouterGroup)

	sub := sr.Router("/api")
	if sub == nil {
		t.Fatal("expected non-nil sub-router")
	}
	if sub.url != "/api" {
		t.Errorf("expected url=/api, got %s", sub.url)
	}
}

func TestSubRouter_CombineURL(t *testing.T) {
	engine := gin.New()
	sr := NewSubRouter(&engine.RouterGroup)
	sub := sr.Router("/api/v1")

	combined := sub.combineURL("/users")
	if combined != "/api/v1/users" {
		t.Errorf("expected /api/v1/users, got %s", combined)
	}
}

// --- WrapHandler Tests ---

type testRequest struct {
	request.GetRequest
}

type testResponse struct {
	Message string `json:"message"`
}

func TestWrapHandler_Success(t *testing.T) {
	resetGlobals()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	handler := reflect.ValueOf(func(req *testRequest) testResponse {
		return testResponse{Message: "hello"}
	})

	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, false, nil)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if w.Body.String() != `{"message":"hello"}` {
		t.Errorf("unexpected body: %s", w.Body.String())
	}
}

func TestWrapHandler_NilResponse(t *testing.T) {
	resetGlobals()

	engine := gin.New()
	engine.GET("/test", func(c *gin.Context) {
		handler := reflect.ValueOf(func(req *testRequest) any {
			return nil
		})
		WrapHandler(c, reflect.TypeOf(testRequest{}), handler, false, nil)
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	engine.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204, got %d", w.Code)
	}
}

func TestWrapHandler_WithContext(t *testing.T) {
	resetGlobals()

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	SerializeFunc = func(obj interface{}, context ctx.Context) interface{} {
		if prefix, ok := context.GetString("prefix"); ok {
			resp := obj.(testResponse)
			resp.Message = prefix + resp.Message
			return resp
		}
		return obj
	}

	handler := reflect.ValueOf(func(req *testRequest) (testResponse, ctx.Context) {
		return testResponse{Message: "world"}, ctx.Context{"prefix": "hello "}
	})

	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, false, nil)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestWrapHandler_AuthRequired_NoAuth(t *testing.T) {
	resetGlobals()
	HasAuthenticatorFunc = func() bool { return true }
	AuthenticateFunc = func(c *gin.Context) (model.User, error) { return nil, nil }

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	handler := reflect.ValueOf(func(req *testRequest) testResponse {
		return testResponse{Message: "hello"}
	})

	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, true, nil)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", w.Code)
	}
}

func TestWrapHandler_AuthRequired_WithAuth(t *testing.T) {
	resetGlobals()
	testUser := &mockUser{id: uuid.New(), roles: []string{"user"}}
	HasAuthenticatorFunc = func() bool { return true }
	AuthenticateFunc = func(c *gin.Context) (model.User, error) { return testUser, nil }

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	handler := reflect.ValueOf(func(req *testRequest) testResponse {
		return testResponse{Message: "authenticated"}
	})

	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, true, nil)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestWrapHandler_RoleRequired_HasRole(t *testing.T) {
	resetGlobals()
	testUser := &mockUser{id: uuid.New(), roles: []string{"admin"}}
	HasAuthenticatorFunc = func() bool { return true }
	AuthenticateFunc = func(c *gin.Context) (model.User, error) { return testUser, nil }

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	handler := reflect.ValueOf(func(req *testRequest) testResponse {
		return testResponse{Message: "admin access"}
	})

	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, true, []string{"admin"})

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestWrapHandler_RoleRequired_MissingRole(t *testing.T) {
	resetGlobals()
	testUser := &mockUser{id: uuid.New(), roles: []string{"user"}}
	HasAuthenticatorFunc = func() bool { return true }
	AuthenticateFunc = func(c *gin.Context) (model.User, error) { return testUser, nil }

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/test", nil)

	handler := reflect.ValueOf(func(req *testRequest) testResponse {
		return testResponse{Message: "admin access"}
	})

	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, true, []string{"admin"})

	if w.Code != http.StatusForbidden {
		t.Errorf("expected 403, got %d", w.Code)
	}
}

// --- RegisterManually Tests ---

func TestSubRouter_RegisterManually_DryRun(t *testing.T) {
	resetGlobals()

	var collectedRoutes []Route
	IsDryRunFunc = func() bool { return true }
	AddRouteFunc = func(r Route) { collectedRoutes = append(collectedRoutes, r) }
	HasAuthenticatorFunc = func() bool { return false }

	engine := gin.New()
	sr := NewSubRouter(&engine.RouterGroup)
	sub := sr.Router("/api")

	sub.RegisterManually("/users", func(req *testRequest) testResponse {
		return testResponse{}
	}, false)

	if len(collectedRoutes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(collectedRoutes))
	}

	if collectedRoutes[0].Path != "/api/users" {
		t.Errorf("expected path /api/users, got %s", collectedRoutes[0].Path)
	}
	if collectedRoutes[0].Method != http.MethodGet {
		t.Errorf("expected GET method, got %s", collectedRoutes[0].Method)
	}
}

func TestSubRouter_InvalidHandler(t *testing.T) {
	resetGlobals()

	engine := gin.New()
	sr := NewSubRouter(&engine.RouterGroup)

	defer func() {
		if recover() == nil {
			t.Error("expected panic for invalid handler")
		}
	}()

	// Handler with no parameters
	sr.Register("/test", func() testResponse {
		return testResponse{}
	})
}

func TestSubRouter_NonPointerParam(t *testing.T) {
	resetGlobals()

	engine := gin.New()
	sr := NewSubRouter(&engine.RouterGroup)

	defer func() {
		if recover() == nil {
			t.Error("expected panic for non-pointer parameter")
		}
	}()

	// Handler with non-pointer parameter
	sr.Register("/test", func(req testRequest) testResponse {
		return testResponse{}
	})
}

func TestWrapHandler_AuthErrorAndPublicStaleCookie(t *testing.T) {
	resetGlobals()
	HasAuthenticatorFunc = func() bool { return true }

	// Missing/stale creds (nil, nil) on a public route must still invoke the handler.
	AuthenticateFunc = func(_ *gin.Context) (model.User, error) { return nil, nil }
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/public", nil)
	handler := reflect.ValueOf(func(req *testRequest) testResponse {
		return testResponse{Message: "public-ok"}
	})
	WrapHandler(c, reflect.TypeOf(testRequest{}), handler, false, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "public-ok") {
		t.Fatalf("expected 200 public-ok on stale/missing creds, got %d %s", w.Code, w.Body.String())
	}

	// *auth.AuthError routes to ErrorWriterFunc (403/429) instead of panicking 500.
	AuthenticateFunc = func(_ *gin.Context) (model.User, error) {
		return nil, auth.ErrRateLimited.WithRetryAfter(45 * time.Second)
	}
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/protected", nil)
	WrapHandler(c2, reflect.TypeOf(testRequest{}), handler, true, nil)
	if w2.Code != http.StatusTooManyRequests || w2.Header().Get("Retry-After") != "45" {
		t.Fatalf("expected 429 with Retry-After=45, got %d hdr=%q body=%s", w2.Code, w2.Header().Get("Retry-After"), w2.Body.String())
	}

	// Unexpected non-AuthError still panics so Recovery turns it into a 500.
	AuthenticateFunc = func(_ *gin.Context) (model.User, error) {
		return nil, errors.New("db connection refused")
	}
	w3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(w3)
	c3.Request = httptest.NewRequest(http.MethodGet, "/protected", nil)
	didPanic := false
	func() {
		defer func() {
			if recover() != nil {
				didPanic = true
			}
		}()
		WrapHandler(c3, reflect.TypeOf(testRequest{}), handler, true, nil)
	}()
	if !didPanic {
		t.Fatal("expected unexpected non-AuthError to panic for 500 recovery")
	}
}

func TestWrapHandler_HandlerAuthErrorAnd401_403RouteToErrorWriter(t *testing.T) {
	resetGlobals()
	defer resetGlobals()

	var written []error
	ErrorWriterFunc = func(c *gin.Context, err error) {
		written = append(written, err)
		auth.DefaultErrorWriter(c, err)
	}

	// Handler returning *auth.AuthError routes through ErrorWriter instead of panicking.
	w1 := httptest.NewRecorder()
	c1, _ := gin.CreateTestContext(w1)
	c1.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	errHandler := reflect.ValueOf(func(_ *testRequest) any {
		return auth.ErrRateLimited.WithRetryAfter(30 * time.Second)
	})
	WrapHandler(c1, reflect.TypeOf(testRequest{}), errHandler, false, nil)
	if w1.Code != http.StatusTooManyRequests || w1.Header().Get("Retry-After") != "30" || len(written) != 1 {
		t.Fatalf("expected handler *AuthError routed to ErrorWriter, got code=%d retry=%q written=%d", w1.Code, w1.Header().Get("Retry-After"), len(written))
	}

	// Handler returning plain non-AuthError still panics.
	wPlain := httptest.NewRecorder()
	cPlain, _ := gin.CreateTestContext(wPlain)
	cPlain.Request = httptest.NewRequest(http.MethodGet, "/test", nil)
	plainErrHandler := reflect.ValueOf(func(_ *testRequest) any {
		return errors.New("unexpected failure")
	})
	didPanic := false
	func() {
		defer func() {
			if recover() != nil {
				didPanic = true
			}
		}()
		WrapHandler(cPlain, reflect.TypeOf(testRequest{}), plainErrHandler, false, nil)
	}()
	if !didPanic {
		t.Fatal("expected non-AuthError handler return to panic")
	}

	// 401 and 403 route through ErrorWriterFunc.
	HasAuthenticatorFunc = func() bool { return true }
	AuthenticateFunc = func(_ *gin.Context) (model.User, error) { return nil, nil }
	okHandler := reflect.ValueOf(func(_ *testRequest) testResponse { return testResponse{Message: "ok"} })

	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodGet, "/protected", nil)
	WrapHandler(c2, reflect.TypeOf(testRequest{}), okHandler, true, nil)
	if w2.Code != http.StatusUnauthorized || len(written) != 2 || !errors.Is(written[1], auth.ErrUnauthorized) {
		t.Fatalf("expected 401 routed to ErrorWriter, got code=%d written=%v", w2.Code, written)
	}

	AuthenticateFunc = func(_ *gin.Context) (model.User, error) {
		return &mockUser{id: uuid.New(), roles: []string{"user"}}, nil
	}
	w3 := httptest.NewRecorder()
	c3, _ := gin.CreateTestContext(w3)
	c3.Request = httptest.NewRequest(http.MethodGet, "/admin", nil)
	WrapHandler(c3, reflect.TypeOf(testRequest{}), okHandler, true, []string{"admin"})
	if w3.Code != http.StatusForbidden || len(written) != 3 || !errors.Is(written[2], auth.ErrForbidden) {
		t.Fatalf("expected 403 routed to ErrorWriter, got code=%d written=%v", w3.Code, written)
	}
}
