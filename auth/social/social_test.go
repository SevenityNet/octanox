package social

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/auth"
)

func TestValidateSafeRedirect(t *testing.T) {
	const origin = "https://app.example.com"
	cases := []struct {
		name    string
		raw     string
		origin  string
		want    string
		wantErr bool
	}{
		{"relative path", "/dashboard", origin, "/dashboard", false},
		{"relative with query", "/settings/security?tab=mfa", origin, "/settings/security?tab=mfa", false},
		{"relative cleaned dot", "/a/./b", origin, "/a/b", false},
		{"same origin absolute", "https://app.example.com/auth/done?ok=1", origin, "https://app.example.com/auth/done?ok=1", false},
		{"relative when origin empty", "/home", "", "/home", false},
		{"absolute rejected when origin empty", "https://app.example.com/home", "", "", true},
		{"foreign origin", "https://evil.com/phish", origin, "", true},
		{"host prefix spoof", "https://app.example.com.evil.com/x", origin, "", true},
		{"userinfo spoof", "https://app.example.com@evil.com/x", origin, "", true},
		{"scheme mismatch", "http://app.example.com/x", origin, "", true},
		{"port mismatch", "https://app.example.com:8443/x", origin, "", true},
		{"protocol relative", "//evil.com/x", origin, "", true},
		{"backslash bypass", `/\evil.com`, origin, "", true},
		{"dot-dot escape", "/../secret", origin, "", true},
		{"nested dot-dot escape", "/a/../../secret", origin, "", true},
		{"encoded dot-dot escape", "/%2e%2e/secret", origin, "", true},
		{"javascript scheme", "javascript:alert(1)", origin, "", true},
		{"bare relative without slash", "dashboard", origin, "", true},
		{"control char crlf", "/ok\r\nSet-Cookie: a=b", origin, "", true},
		{"empty", "", origin, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateSafeRedirect(tc.raw, tc.origin)
			if tc.wantErr {
				if !errors.Is(err, auth.ErrRedirectInvalid) {
					t.Fatalf("ValidateSafeRedirect(%q) = (%q, %v), want ErrRedirectInvalid", tc.raw, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ValidateSafeRedirect(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
			}
		})
	}
}

func startMockProviderServer(t *testing.T, expectedChallenge *string, userInfoStatus *int, userInfoBody *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if *expectedChallenge != "" && gotChallenge != *expectedChallenge {
				http.Error(w, "pkce mismatch", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "mock-access-token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer mock-access-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(*userInfoStatus)
			_, _ = w.Write([]byte(*userInfoBody))
		default:
			http.NotFound(w, r)
		}
	}))
}

func newGinContextForRequest(req *http.Request) (*gin.Context, *httptest.ResponseRecorder) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = req
	return c, w
}

func TestSocialLoginLinkAndGuards(t *testing.T) {
	expectedChallenge := ""
	userStatus := http.StatusOK
	userBody := `{"id":"123456789","username":"mats","discriminator":"0","email":"mats@example.com"}`
	srv := startMockProviderServer(t, &expectedChallenge, &userStatus, &userBody)
	defer srv.Close()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	stateStore := auth.NewMemoryStateStore()
	svc, err := NewService(Config{
		StateStore:    stateStore,
		AllowedOrigin: "https://panel.example.com",
		CookieSecure:  true,
		StateTTL:      5 * time.Minute,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	discordCfg := DiscordPreset("cid", "csec", "https://api.example.com/v1/auth/discord/callback")
	discordCfg.OAuth2.Endpoint.AuthURL = srv.URL + "/authorize"
	discordCfg.OAuth2.Endpoint.TokenURL = srv.URL + "/token"
	discordCfg.UserInfoURL = srv.URL + "/userinfo"
	discordCfg.MaxUserInfoBytes = 256
	if err := svc.RegisterProvider(discordCfg); err != nil {
		t.Fatalf("RegisterProvider failed: %v", err)
	}

	// Open redirect rejected at BeginLogin.
	c, _ := newGinContextForRequest(httptest.NewRequest(http.MethodGet, "/login", nil))
	if _, err := svc.BeginLogin(context.Background(), c, "discord", "https://evil.com/steal"); !errors.Is(err, auth.ErrRedirectInvalid) {
		t.Fatalf("open redirect: got %v, want ErrRedirectInvalid", err)
	}

	// BeginLogin sets HttpOnly SameSite=Lax path-scoped cookie and PKCE S256 challenge.
	c, w := newGinContextForRequest(httptest.NewRequest(http.MethodGet, "/login", nil))
	authURL, err := svc.BeginLogin(context.Background(), c, "discord", "https://panel.example.com/after")
	if err != nil {
		t.Fatalf("BeginLogin failed: %v", err)
	}
	parsedAuth, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authURL: %v", err)
	}
	state := parsedAuth.Query().Get("state")
	expectedChallenge = parsedAuth.Query().Get("code_challenge")
	if state == "" || expectedChallenge == "" || parsedAuth.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("missing PKCE/state params in %q", authURL)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != defaultStateCookieName || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/v1/auth/discord/callback" {
		t.Fatalf("unexpected state cookie: %+v", cookies)
	}
	stateCookie := cookies[0]

	// Mismatched binding cookie must fail AND leave the owner's state intact.
	badReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?state="+state+"&code=abc", nil)
	badReq.AddCookie(&http.Cookie{Name: defaultStateCookieName, Value: "wrong-state"})
	cBad, _ := newGinContextForRequest(badReq)
	if _, err := svc.CompleteCallback(context.Background(), cBad, "discord"); !errors.Is(err, auth.ErrStateInvalid) {
		t.Fatalf("mismatched cookie: got %v, want ErrStateInvalid", err)
	}

	// Valid callback succeeds, clears cookie, and verifies PKCE.
	goodReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?state="+state+"&code=abc", nil)
	goodReq.AddCookie(stateCookie)
	cGood, wGood := newGinContextForRequest(goodReq)
	res, err := svc.CompleteCallback(context.Background(), cGood, "discord")
	if err != nil {
		t.Fatalf("CompleteCallback failed: %v", err)
	}
	if res.Mode != ModeLogin || res.Provider != "discord" || res.Identity.Subject != "123456789" || res.RedirectTo != "https://panel.example.com/after" {
		t.Fatalf("unexpected callback result: %+v", res)
	}
	cleared := wGood.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge != -1 {
		t.Fatalf("expected state cookie to be cleared, got %+v", cleared)
	}

	// Replaying the same callback state must fail (atomic Pop).
	cReplay, _ := newGinContextForRequest(goodReq)
	if _, err := svc.CompleteCallback(context.Background(), cReplay, "discord"); !errors.Is(err, auth.ErrStateInvalid) {
		t.Fatalf("replayed callback: got %v, want ErrStateInvalid", err)
	}

	// Link mode preserves subject + sessionID binding.
	cLinkStart, wLinkStart := newGinContextForRequest(httptest.NewRequest(http.MethodGet, "/link", nil))
	linkURL, err := svc.BeginLink(context.Background(), cLinkStart, "discord", "user-99", "sess-77", "/profile")
	if err != nil {
		t.Fatalf("BeginLink failed: %v", err)
	}
	parsedLink, _ := url.Parse(linkURL)
	linkState := parsedLink.Query().Get("state")
	expectedChallenge = parsedLink.Query().Get("code_challenge")
	linkReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?state="+linkState+"&code=xyz", nil)
	linkReq.AddCookie(wLinkStart.Result().Cookies()[0])
	cLinkDone, _ := newGinContextForRequest(linkReq)
	linkRes, err := svc.CompleteCallback(context.Background(), cLinkDone, "discord")
	if err != nil {
		t.Fatalf("link CompleteCallback failed: %v", err)
	}
	if linkRes.Mode != ModeLink || linkRes.LinkSubject != "user-99" || linkRes.LinkSessionID != "sess-77" || linkRes.RedirectTo != "/profile" {
		t.Fatalf("unexpected link result: %+v", linkRes)
	}

	// Empty subject from provider is rejected.
	userBody = `{"id":"","username":"ghost"}`
	cEmpty, wEmpty := newGinContextForRequest(httptest.NewRequest(http.MethodGet, "/login", nil))
	emptyURL, _ := svc.BeginLogin(context.Background(), cEmpty, "discord", "")
	pEmpty, _ := url.Parse(emptyURL)
	expectedChallenge = pEmpty.Query().Get("code_challenge")
	emptyReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?state="+pEmpty.Query().Get("state")+"&code=abc", nil)
	emptyReq.AddCookie(wEmpty.Result().Cookies()[0])
	cEmptyCb, _ := newGinContextForRequest(emptyReq)
	if _, err := svc.CompleteCallback(context.Background(), cEmptyCb, "discord"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("empty subject: got %v, want ErrUnauthorized", err)
	}

	// Oversized userinfo body (> MaxUserInfoBytes) is rejected.
	userBody = `{"id":"1","username":"` + strings.Repeat("a", 300) + `"}`
	cBig, wBig := newGinContextForRequest(httptest.NewRequest(http.MethodGet, "/login", nil))
	bigURL, _ := svc.BeginLogin(context.Background(), cBig, "discord", "")
	pBig, _ := url.Parse(bigURL)
	expectedChallenge = pBig.Query().Get("code_challenge")
	bigReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?state="+pBig.Query().Get("state")+"&code=abc", nil)
	bigReq.AddCookie(wBig.Result().Cookies()[0])
	cBigCb, _ := newGinContextForRequest(bigReq)
	if _, err := svc.CompleteCallback(context.Background(), cBigCb, "discord"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("oversized userinfo: got %v, want ErrUnauthorized", err)
	}

	// Non-200 userinfo status is rejected.
	userStatus = http.StatusBadGateway
	userBody = `{"id":"1"}`
	c502, w502 := newGinContextForRequest(httptest.NewRequest(http.MethodGet, "/login", nil))
	u502, _ := svc.BeginLogin(context.Background(), c502, "discord", "")
	p502, _ := url.Parse(u502)
	expectedChallenge = p502.Query().Get("code_challenge")
	r502 := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?state="+p502.Query().Get("state")+"&code=abc", nil)
	r502.AddCookie(w502.Result().Cookies()[0])
	c502Cb, _ := newGinContextForRequest(r502)
	if _, err := svc.CompleteCallback(context.Background(), c502Cb, "discord"); !errors.Is(err, auth.ErrUnauthorized) {
		t.Fatalf("non-200 userinfo: got %v, want ErrUnauthorized", err)
	}

	// Known RFC 6749 error param maps to fixed code in Details without reflecting raw text into Message.
	knownReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?error=access_denied", nil)
	cKnown, _ := newGinContextForRequest(knownReq)
	_, err = svc.CompleteCallback(context.Background(), cKnown, "discord")
	var knownAE *auth.AuthError
	if !errors.As(err, &knownAE) || knownAE.Message != "OAuth authorization denied" || knownAE.Details["oauth_error"] != "access_denied" {
		t.Fatalf("unexpected known error mapping: %+v", knownAE)
	}

	// Unknown error param maps to "provider_error" and never leaks raw query text into Message or Details.
	rawInject := "evil<script>alert(1)</script>"
	unkReq := httptest.NewRequest(http.MethodGet, "/v1/auth/discord/callback?error="+url.QueryEscape(rawInject), nil)
	cUnk, _ := newGinContextForRequest(unkReq)
	_, err = svc.CompleteCallback(context.Background(), cUnk, "discord")
	var unkAE *auth.AuthError
	if !errors.As(err, &unkAE) || unkAE.Details["oauth_error"] != "provider_error" || strings.Contains(unkAE.Message, rawInject) {
		t.Fatalf("raw error param must not be reflected: %+v", unkAE)
	}
}
