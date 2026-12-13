package oidcserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/sevenitynet/octanox/auth"
	"github.com/sevenitynet/octanox/model"
	"golang.org/x/oauth2"
)

func init() {
	gin.SetMode(gin.TestMode)
}

type memKeyStore struct {
	mu      sync.Mutex
	records []SigningKeyRecord
	lockMu  sync.Mutex
}

func (s *memKeyStore) ListJWKSKeys(_ context.Context, retiredAfter time.Time) ([]SigningKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SigningKeyRecord, 0, len(s.records))
	for _, r := range s.records {
		if r.RetiredAt == nil || r.RetiredAt.After(retiredAfter) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *memKeyStore) GetActiveKey(_ context.Context, alg string) (*SigningKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.records) - 1; i >= 0; i-- {
		r := s.records[i]
		if r.EffectiveAlgorithm() == alg && r.Active && r.RetiredAt == nil {
			cp := r
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *memKeyStore) GetPendingKey(_ context.Context, alg string) (*SigningKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.records {
		if r.EffectiveAlgorithm() == alg && !r.Active && r.RetiredAt == nil {
			cp := r
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *memKeyStore) CreateKey(_ context.Context, rec SigningKeyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
	return nil
}

func (s *memKeyStore) ActivateKey(_ context.Context, newKID, oldKID string, retiredAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt := retiredAt.UTC()
	for i := range s.records {
		if oldKID != "" && s.records[i].KID == oldKID {
			s.records[i].Active = false
			s.records[i].RetiredAt = &rt
		}
		if s.records[i].KID == newKID {
			s.records[i].Active = true
		}
	}
	return nil
}

func (s *memKeyStore) WithRotationLock(ctx context.Context, _ string, fn func(context.Context) error) error {
	s.lockMu.Lock()
	defer s.lockMu.Unlock()
	return fn(ctx)
}

type memClientStore struct {
	clients map[string]*Client
}

func (s *memClientStore) GetClient(_ context.Context, clientID string) (*Client, error) {
	c, ok := s.clients[clientID]
	if !ok {
		return nil, nil
	}
	cp := *c
	return &cp, nil
}

func (s *memClientStore) VerifyClientSecret(_ context.Context, client *Client, rawSecret string) (bool, error) {
	return VerifyClientSecretHash(client.SecretHash, rawSecret), nil
}

type testModelUser struct {
	id uuid.UUID
}

func (u *testModelUser) ID() uuid.UUID    { return u.id }
func (u *testModelUser) HasRole(string) bool { return false }

type testRPProvider struct {
	userInfoURL string
	httpClient  *http.Client
	gotSub      string
	gotClaims   map[string]any
	gotEmail    string
	user        *testModelUser
}

func (p *testRPProvider) ProvideForLogin(accessToken string) (model.User, error) {
	return p.ProvideForLoginWithIDToken(accessToken, nil)
}

func (p *testRPProvider) ProvideForLoginWithIDToken(accessToken string, idClaims map[string]any) (model.User, error) {
	p.gotClaims = idClaims
	req, err := http.NewRequest(http.MethodGet, p.userInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, io.ErrUnexpectedEOF
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	p.gotSub, _ = body["sub"].(string)
	p.gotEmail, _ = body["email"].(string)
	return p.user, nil
}

func (p *testRPProvider) ProvideByID(id uuid.UUID) (model.User, error) {
	return &testModelUser{id: id}, nil
}

func newTestSecretBox(t *testing.T) *auth.SecretBox {
	t.Helper()
	box, err := auth.NewSecretBox(DefaultKeyPrefix, []byte("0123456789abcdef0123456789abcdef"), nil)
	if err != nil {
		t.Fatalf("NewSecretBox: %v", err)
	}
	return box
}

func newTestSessionManager(t *testing.T, nowFn func() time.Time) *auth.SessionManager {
	t.Helper()
	sm, err := auth.NewSessionManager(auth.SessionConfig{
		AccessSecret: []byte("super-secret-32-byte-access-key!"),
		Issuer:       "MTN-Media Auth",
		Audience:     "mtnmedia.group",
		Now:          nowFn,
	})
	if err != nil {
		t.Fatalf("NewSessionManager: %v", err)
	}
	return sm
}

func mountTestIdP(t *testing.T, cfg Config) (*Server, *httptest.Server, *string) {
	t.Helper()
	var currentSub string
	authTime := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)

	r := gin.New()
	var srv *Server
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.ServeHTTP(w, req)
	}))
	t.Cleanup(ts.Close)

	cfg.Endpoints = Endpoints{
		IssuerURL:             ts.URL + "/v1",
		AuthorizationEndpoint: "/auth/oauth2",
		TokenEndpoint:         "/auth/oauth2/token",
		UserInfoEndpoint:      "/auth/userinfo",
		JWKSURI:               ts.URL + "/.well-known/jwks.json",
	}
	if cfg.Hooks.BuildAuthorizeRedirect == nil {
		cfg.Hooks.BuildAuthorizeRedirect = func(_ *gin.Context, client *Client, p AuthorizeParams) (string, error) {
			q := url.Values{}
			q.Set("client_id", p.ClientID)
			q.Set("redirect_url", p.RedirectURI)
			q.Set("state", p.State)
			if p.Scope != "" {
				q.Set("scope", p.Scope)
			}
			if p.Nonce != "" {
				q.Set("nonce", p.Nonce)
			}
			if p.CodeChallenge != "" {
				q.Set("code_challenge", p.CodeChallenge)
				q.Set("code_challenge_method", p.CodeChallengeMethod)
			}
			return "https://panel.example.test/oauth2/" + url.PathEscape(client.ID) + "/authenticate?" + q.Encode(), nil
		}
	}
	if cfg.Hooks.BuildClaims == nil {
		cfg.Hooks.BuildClaims = func(_ context.Context, subject string, _ *Client, _ []string) (map[string]any, error) {
			return map[string]any{
				"name":               "Ada Lovelace",
				"given_name":         "Ada",
				"family_name":        "Lovelace",
				"preferred_username": "ada@example.test",
				"email":              "ada@example.test",
				"email_verified":     true,
				"roles":              []string{"user", "admin"},
				"groups":             []string{"user", "admin"},
			}, nil
		}
	}

	var err error
	srv, err = New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	r.GET("/.well-known/openid-configuration", srv.DiscoveryHandler())
	r.GET("/v1/.well-known/openid-configuration", srv.DiscoveryHandler())
	r.GET("/.well-known/jwks.json", srv.JWKSHandler())
	r.GET("/v1/.well-known/jwks.json", srv.JWKSHandler())
	r.GET("/v1/auth/oauth2", srv.AuthorizeHandler())
	r.GET("/v1/auth/oauth2/:appID", srv.PreflightHandler("appID"))
	r.POST("/v1/auth/oauth2/login", func(c *gin.Context) {
		if currentSub != "" {
			auth.WithPrincipal(c, &auth.Principal{
				Subject:  currentSub,
				AuthTime: authTime,
			})
		}
		srv.ApproveHandler()(c)
	})
	r.POST("/v1/auth/oauth2/token", srv.TokenHandler())
	r.GET("/v1/auth/userinfo", srv.UserInfoHandler())

	return srv, ts, &currentSub
}

func TestEndToEndInteropAllAlgorithms(t *testing.T) {
	userID := uuid.New()
	clientSecret := "s3cr3t+with/special=chars"
	redirectURI := "http://rp.example.test/auth/oauth2/callback"

	clients := map[string]*Client{
		"client-rs256": {
			ID:                "client-rs256",
			Name:              "RS256 App",
			Icon:              "icon-rs",
			SecretHash:        HashClientSecret(clientSecret),
			RedirectURIs:      []string{redirectURI},
			IDTokenSigningAlg: AlgRS256,
		},
		"client-es384": {
			ID:                "client-es384",
			Name:              "ES384 App",
			Icon:              "icon-es",
			SecretHash:        HashClientSecret(clientSecret),
			RedirectURIs:      []string{redirectURI},
			IDTokenSigningAlg: AlgES384,
		},
		"client-mldsa65": {
			ID:                "client-mldsa65",
			Name:              "ML-DSA App",
			Icon:              "icon-pq",
			SecretHash:        HashClientSecret(clientSecret),
			RedirectURIs:      []string{redirectURI},
			SkipAuthorize:     true,
			IDTokenSigningAlg: AlgMLDSA65,
		},
	}

	ks := &memKeyStore{}
	srv, idpTS, currentSub := mountTestIdP(t, Config{
		KeyStore:       ks,
		ClientStore:    &memClientStore{clients: clients},
		SessionManager: newTestSessionManager(t, nil),
		SecretBox:      newTestSecretBox(t),
	})
	*currentSub = userID.String()

	if err := srv.RotateKeys(context.Background()); err != nil {
		t.Fatalf("RotateKeys bootstrap: %v", err)
	}

	jwksResp, err := http.Get(idpTS.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	defer jwksResp.Body.Close()
	if got := jwksResp.Header.Get("Cache-Control"); got != "public, max-age=3600" {
		t.Fatalf("JWKS Cache-Control = %q", got)
	}
	var jwksDoc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.NewDecoder(jwksResp.Body).Decode(&jwksDoc); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(jwksDoc.Keys) != 3 {
		t.Fatalf("expected 3 JWKs (RS256, ES384, ML-DSA-65), got %d", len(jwksDoc.Keys))
	}
	for _, k := range jwksDoc.Keys {
		for _, secretField := range []string{"d", "p", "q", "dp", "dq", "qi", "priv"} {
			if _, leaked := k[secretField]; leaked {
				t.Fatalf("JWK leaked private field %q", secretField)
			}
		}
	}

	issuer := idpTS.URL + "/v1"

	for _, tc := range []struct {
		clientID string
		alg      string
	}{
		{"client-rs256", AlgRS256},
		{"client-es384", AlgES384},
		{"client-mldsa65", AlgMLDSA65},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			directToken, err := srv.CreateIDToken(context.Background(), clients[tc.clientID], userID.String(), "direct-nonce", time.Now().UTC(), []string{"openid", "profile", "email"})
			if err != nil {
				t.Fatalf("CreateIDToken(%s): %v", tc.alg, err)
			}
			if err := auth.ValidateIDTokenWithIssuer(directToken, issuer, tc.clientID, "direct-nonce"); err != nil {
				t.Fatalf("ValidateIDTokenWithIssuer(%s): %v", tc.alg, err)
			}

			provider := &testRPProvider{
				userInfoURL: issuer + "/auth/userinfo",
				httpClient:  idpTS.Client(),
				user:        &testModelUser{id: userID},
			}
			rpAuth := auth.NewOAuth2BearerAuthenticator(auth.OAuth2Config{
				Provider: provider,
				Endpoint: oauth2.Endpoint{
					AuthURL:  issuer + "/auth/oauth2",
					TokenURL: issuer + "/auth/oauth2/token",
				},
				Scopes:               []string{"openid", "profile", "email"},
				ClientID:             tc.clientID,
				ClientSecret:         clientSecret,
				Domain:               "http://rp.example.test",
				BasePath:             "/auth",
				LoginSuccessRedirect: "http://rp.example.test/done",
				Secret:               "rp-session-secret-must-be-32-bytes!",
			}).EnableOIDCValidation(issuer).EnableStateCookie()

			rpRouter := gin.New()
			rpAuth.RegisterRoutes(rpRouter.Group("/auth"))

			// Step 1: RP /auth/login issues state, PKCE S256 challenge, nonce, and state cookie.
			loginRec := httptest.NewRecorder()
			rpRouter.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
			if loginRec.Code != http.StatusFound {
				t.Fatalf("RP /login status = %d", loginRec.Code)
			}
			stateCookies := loginRec.Result().Cookies()

			// Step 2: Follow redirect to IdP AuthorizeHandler.
			noRedirectClient := &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			authResp, err := noRedirectClient.Get(loginRec.Header().Get("Location"))
			if err != nil {
				t.Fatalf("IdP authorize: %v", err)
			}
			defer authResp.Body.Close()
			if authResp.StatusCode != http.StatusFound {
				t.Fatalf("IdP authorize status = %d", authResp.StatusCode)
			}
			consentURL, err := url.Parse(authResp.Header.Get("Location"))
			if err != nil {
				t.Fatalf("parse consent redirect: %v", err)
			}
			cq := consentURL.Query()

			// Step 3: PreflightHandler returns app metadata and OIDC flags.
			preflightURL := issuer + "/auth/oauth2/" + tc.clientID + "?redirect_url=" + url.QueryEscape(cq.Get("redirect_url")) + "&scope=" + url.QueryEscape(cq.Get("scope"))
			pfResp, err := http.Get(preflightURL)
			if err != nil {
				t.Fatalf("preflight: %v", err)
			}
			defer pfResp.Body.Close()
			var pfBody map[string]any
			if err := json.NewDecoder(pfResp.Body).Decode(&pfBody); err != nil {
				t.Fatalf("decode preflight: %v", err)
			}
			if pfBody["supports_oidc"] != true || pfBody["app_name"] != clients[tc.clientID].Name {
				t.Fatalf("unexpected preflight body: %v", pfBody)
			}

			// Step 4: ApproveHandler mints single-use authorization code.
			approveParams := url.Values{}
			approveParams.Set("aid", tc.clientID)
			approveParams.Set("state", cq.Get("state"))
			approveParams.Set("redirect_uri", cq.Get("redirect_url"))
			approveParams.Set("scope", cq.Get("scope"))
			approveParams.Set("nonce", cq.Get("nonce"))
			approveParams.Set("code_challenge", cq.Get("code_challenge"))
			approveParams.Set("code_challenge_method", cq.Get("code_challenge_method"))
			approveResp, err := http.Post(issuer+"/auth/oauth2/login?"+approveParams.Encode(), "", nil)
			if err != nil {
				t.Fatalf("approve: %v", err)
			}
			defer approveResp.Body.Close()
			if approveResp.StatusCode != http.StatusOK {
				t.Fatalf("approve status = %d", approveResp.StatusCode)
			}
			var approveBody struct {
				AuthorizationCode string `json:"authorization_code"`
				Scope             string `json:"scope"`
			}
			if err := json.NewDecoder(approveResp.Body).Decode(&approveBody); err != nil {
				t.Fatalf("decode approve: %v", err)
			}
			if approveBody.AuthorizationCode == "" {
				t.Fatal("empty authorization_code")
			}

			// Step 5: RP callback exchanges code at TokenHandler, verifies ID token via Discovery+JWKS, and fetches UserInfo.
			cbReq := httptest.NewRequest(http.MethodGet, "/auth/oauth2/callback?code="+url.QueryEscape(approveBody.AuthorizationCode)+"&state="+url.QueryEscape(cq.Get("state")), nil)
			for _, ck := range stateCookies {
				cbReq.AddCookie(ck)
			}
			cbRec := httptest.NewRecorder()
			rpRouter.ServeHTTP(cbRec, cbReq)
			if cbRec.Code != http.StatusFound {
				t.Fatalf("RP callback status = %d", cbRec.Code)
			}
			finalLoc := cbRec.Header().Get("Location")
			if strings.Contains(finalLoc, "error=") {
				t.Fatalf("RP callback returned error redirect: %s", finalLoc)
			}
			if provider.gotSub != userID.String() || provider.gotEmail != "ada@example.test" {
				t.Fatalf("unexpected userinfo result: sub=%q email=%q", provider.gotSub, provider.gotEmail)
			}
			if provider.gotClaims["sub"] != userID.String() || provider.gotClaims["nonce"] != cq.Get("nonce") {
				t.Fatalf("unexpected validated ID token claims: %v", provider.gotClaims)
			}
		})
	}
}

func TestKeyRotationLifecycle(t *testing.T) {
	realNow := time.Now().UTC().Truncate(time.Second)
	clock := realNow.Add(-DefaultKeyMaxAge)
	ks := &memKeyStore{}
	client := &Client{
		ID:                "rot-client",
		Name:              "Rotation Client",
		SecretHash:        HashClientSecret("secret"),
		RedirectURIs:      []string{"https://app.example.test/cb"},
		IDTokenSigningAlg: AlgES384,
	}

	srv, ts, _ := mountTestIdP(t, Config{
		KeyStore:       ks,
		ClientStore:    &memClientStore{clients: map[string]*Client{client.ID: client}},
		SessionManager: newTestSessionManager(t, func() time.Time { return clock }),
		SecretBox:      newTestSecretBox(t),
		SupportedAlgs:  []string{AlgES384},
		Now:            func() time.Time { return clock },
	})

	fetchKIDs := func(serverURL string) []string {
		t.Helper()
		resp, err := http.Get(serverURL + "/.well-known/jwks.json")
		if err != nil {
			t.Fatalf("GET jwks: %v", err)
		}
		defer resp.Body.Close()
		var doc struct {
			Keys []struct {
				KID string `json:"kid"`
			} `json:"keys"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
			t.Fatalf("decode jwks: %v", err)
		}
		kids := make([]string, 0, len(doc.Keys))
		for _, k := range doc.Keys {
			kids = append(kids, k.KID)
		}
		return kids
	}

	// t0: bootstrap active key K1.
	if err := srv.RotateKeys(context.Background()); err != nil {
		t.Fatalf("bootstrap RotateKeys: %v", err)
	}
	k1, _ := ks.GetActiveKey(context.Background(), AlgES384)
	if k1 == nil {
		t.Fatal("expected active key K1 after bootstrap")
	}

	// t0 + 178d (MaxAge - PublishLead): pre-publish pending key K2; JWKS exposes both K1 and K2.
	clock = realNow.Add(-DefaultKeyPublishLead)
	if err := srv.RotateKeys(context.Background()); err != nil {
		t.Fatalf("pre-publish RotateKeys: %v", err)
	}
	k2, _ := ks.GetPendingKey(context.Background(), AlgES384)
	if k2 == nil || k2.KID == k1.KID {
		t.Fatalf("expected distinct pending key K2, got %+v", k2)
	}
	if kids := fetchKIDs(ts.URL); len(kids) != 2 || !slices.Contains(kids, k1.KID) || !slices.Contains(kids, k2.KID) {
		t.Fatalf("expected JWKS to expose K1 and K2 during publish lead, got %v", kids)
	}

	// t0 + 179d: still inside 48h publish lead, so K1 remains active.
	clock = realNow.Add(-24 * time.Hour)
	if err := srv.RotateKeys(context.Background()); err != nil {
		t.Fatalf("mid-lead RotateKeys: %v", err)
	}
	if active, _ := ks.GetActiveKey(context.Background(), AlgES384); active.KID != k1.KID {
		t.Fatalf("K2 promoted early: active=%s", active.KID)
	}

	// Issue T1 signed by K1 right before promotion so its exp is valid against wall clock.
	clock = realNow.Add(-time.Second)
	t1, err := srv.CreateIDToken(context.Background(), client, "user-rot", "n1", clock, []string{"openid"})
	if err != nil {
		t.Fatalf("CreateIDToken T1: %v", err)
	}
	srvPost, tsPost, _ := mountTestIdP(t, Config{
		KeyStore:       ks,
		ClientStore:    &memClientStore{clients: map[string]*Client{client.ID: client}},
		SessionManager: newTestSessionManager(t, func() time.Time { return clock }),
		SecretBox:      newTestSecretBox(t),
		SupportedAlgs:  []string{AlgES384},
		Now:            func() time.Time { return clock },
	})
	t1Post, err := srvPost.CreateIDToken(context.Background(), client, "user-rot", "n1", clock, []string{"openid"})
	if err != nil {
		t.Fatalf("CreateIDToken T1 post: %v", err)
	}

	// t0 + 180d (MaxAge): promote K2 to active and retire K1.
	clock = realNow
	if err := srv.RotateKeys(context.Background()); err != nil {
		t.Fatalf("promote RotateKeys: %v", err)
	}
	if active, _ := ks.GetActiveKey(context.Background(), AlgES384); active == nil || active.KID != k2.KID {
		t.Fatalf("expected K2 active after promotion, got %+v", active)
	}
	t2, err := srv.CreateIDToken(context.Background(), client, "user-rot", "n2", clock, []string{"openid"})
	if err != nil {
		t.Fatalf("CreateIDToken T2: %v", err)
	}

	// Within 30d retention window, both T1 (retired K1) and T2 (active K2) verify via JWKS.
	clock = realNow.Add(15 * 24 * time.Hour)
	if err := auth.ValidateIDTokenWithIssuer(t1, ts.URL+"/v1", client.ID, "n1"); err != nil {
		t.Fatalf("expected T1 to verify during retired retention window: %v", err)
	}
	if err := auth.ValidateIDTokenWithIssuer(t2, ts.URL+"/v1", client.ID, "n2"); err != nil {
		t.Fatalf("expected T2 to verify with active K2: %v", err)
	}

	// After 30d retention window, JWKS drops K1 and only serves K2, so T1 fails with unknown kid.
	clock = realNow.Add(DefaultKeyRetiredRetention + time.Second)
	if kids := fetchKIDs(ts.URL); len(kids) != 1 || kids[0] != k2.KID {
		t.Fatalf("expected retired K1 dropped after 30d, got %v", kids)
	}
	err = auth.ValidateIDTokenWithIssuer(t1Post, tsPost.URL+"/v1", client.ID, "n1")
	if err == nil || !strings.Contains(err.Error(), "unknown kid") {
		t.Fatalf("expected unknown kid error once retired K1 is dropped, got %v", err)
	}
}

func TestSecurityControls(t *testing.T) {
	clientSecret := "correct-secret"
	client := &Client{
		ID:           "sec-client",
		Name:         "Security App",
		SecretHash:   HashClientSecret(clientSecret),
		RedirectURIs: []string{"https://app.example.test/cb"},
	}
	var denyPlan bool
	ks := &memKeyStore{}
	_, ts, currentSub := mountTestIdP(t, Config{
		KeyStore:       ks,
		ClientStore:    &memClientStore{clients: map[string]*Client{client.ID: client}},
		SessionManager: newTestSessionManager(t, nil),
		SecretBox:      newTestSecretBox(t),
		Hooks: Hooks{
			CanIssueToken: func(_ context.Context, _ *Client, _ string, _ []string) error {
				if denyPlan {
					return &OAuthError{Code: "ai_plan_required", Description: "User does not have an active AI plan"}
				}
				return nil
			},
		},
	})
	*currentSub = uuid.New().String()
	issuer := ts.URL + "/v1"

	approveCode := func(t *testing.T, challenge, method string) string {
		t.Helper()
		q := url.Values{
			"aid":          {client.ID},
			"state":        {"st-1"},
			"redirect_uri": {"https://app.example.test/cb"},
			"scope":        {"openid profile"},
		}
		if challenge != "" {
			q.Set("code_challenge", challenge)
		}
		if method != "" {
			q.Set("code_challenge_method", method)
		}
		resp, err := http.Post(issuer+"/auth/oauth2/login?"+q.Encode(), "", nil)
		if err != nil {
			t.Fatalf("approve request: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("approve status = %d", resp.StatusCode)
		}
		var body struct {
			Code string `json:"authorization_code"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode approve: %v", err)
		}
		return body.Code
	}

	exchange := func(t *testing.T, form url.Values, basicUser, basicPass string) (*http.Response, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, issuer+"/auth/oauth2/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if basicUser != "" {
			req.SetBasicAuth(basicUser, basicPass)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("token request: %v", err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp, body
	}

	t.Run("rejects plain PKCE at authorize and approve", func(t *testing.T) {
		q := url.Values{
			"response_type":         {"code"},
			"client_id":             {client.ID},
			"redirect_uri":          {"https://app.example.test/cb"},
			"state":                 {"st-plain"},
			"code_challenge":        {"plain-value"},
			"code_challenge_method": {"plain"},
		}
		resp, err := http.Get(issuer + "/auth/oauth2?" + q.Encode())
		if err != nil {
			t.Fatalf("authorize: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on plain PKCE authorize, got %d", resp.StatusCode)
		}

		approveResp, err := http.Post(issuer+"/auth/oauth2/login?aid="+client.ID+"&state=s1&code_challenge=abc&code_challenge_method=plain", "", nil)
		if err != nil {
			t.Fatalf("approve: %v", err)
		}
		defer approveResp.Body.Close()
		if approveResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on plain PKCE approve, got %d", approveResp.StatusCode)
		}
	})

	t.Run("rejects PKCE S256 mismatch and missing verifier", func(t *testing.T) {
		_, challenge := auth.GeneratePKCE()
		code := approveCode(t, challenge, "S256")
		resp, body := exchange(t, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.test/cb"},
			"code_verifier": {"wrong-verifier-value"},
		}, client.ID, clientSecret)
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "invalid_grant" {
			t.Fatalf("expected invalid_grant on PKCE mismatch, got status=%d body=%v", resp.StatusCode, body)
		}

		code2 := approveCode(t, challenge, "S256")
		resp2, body2 := exchange(t, url.Values{
			"grant_type":   {"authorization_code"},
			"code":         {code2},
			"redirect_uri": {"https://app.example.test/cb"},
		}, client.ID, clientSecret)
		if resp2.StatusCode != http.StatusBadRequest || body2["error"] != "invalid_grant" {
			t.Fatalf("expected invalid_grant on missing verifier, got status=%d body=%v", resp2.StatusCode, body2)
		}
	})

	t.Run("rejects auth code replay after single use", func(t *testing.T) {
		verifier, challenge := auth.GeneratePKCE()
		code := approveCode(t, challenge, "S256")
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.test/cb"},
			"code_verifier": {verifier},
		}
		resp1, body1 := exchange(t, form, client.ID, clientSecret)
		if resp1.StatusCode != http.StatusOK || body1["id_token"] == nil {
			t.Fatalf("first exchange failed: status=%d body=%v", resp1.StatusCode, body1)
		}
		if resp1.Header.Get("Cache-Control") != "no-store" || resp1.Header.Get("Pragma") != "no-cache" {
			t.Fatalf("missing no-store headers on token response: %v", resp1.Header)
		}
		resp2, body2 := exchange(t, form, client.ID, clientSecret)
		if resp2.StatusCode != http.StatusBadRequest || body2["error"] != "invalid_grant" {
			t.Fatalf("expected invalid_grant on replay, got status=%d body=%v", resp2.StatusCode, body2)
		}
	})

	t.Run("rejects wrong client secret without burning auth code", func(t *testing.T) {
		verifier, challenge := auth.GeneratePKCE()
		code := approveCode(t, challenge, "S256")
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.test/cb"},
			"code_verifier": {verifier},
		}
		badResp, badBody := exchange(t, form, client.ID, "wrong-secret")
		if badResp.StatusCode != http.StatusUnauthorized || badBody["error"] != "invalid_client" {
			t.Fatalf("expected 401 invalid_client on bad Basic secret, got status=%d body=%v", badResp.StatusCode, badBody)
		}
		goodResp, _ := exchange(t, form, client.ID, clientSecret)
		if goodResp.StatusCode != http.StatusOK {
			t.Fatalf("expected valid code to survive bad client auth, got status=%d", goodResp.StatusCode)
		}
	})

	t.Run("propagates custom OAuthError from CanIssueToken", func(t *testing.T) {
		denyPlan = true
		defer func() { denyPlan = false }()

		verifier, challenge := auth.GeneratePKCE()
		code := approveCode(t, challenge, "S256")
		resp, body := exchange(t, url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {code},
			"redirect_uri":  {"https://app.example.test/cb"},
			"code_verifier": {verifier},
		}, client.ID, clientSecret)
		if resp.StatusCode != http.StatusBadRequest || body["error"] != "ai_plan_required" {
			t.Fatalf("expected ai_plan_required, got status=%d body=%v", resp.StatusCode, body)
		}
	})

	t.Run("encrypted key round-trip binds kid as AAD", func(t *testing.T) {
		box := newTestSecretBox(t)
		for _, alg := range SupportedAlgs {
			_, rawPEM, err := GenerateKey(alg)
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", alg, err)
			}
			enc, err := encryptPrivateKey(rawPEM, "kid-1", box)
			if err != nil {
				t.Fatalf("encryptPrivateKey(%s): %v", alg, err)
			}
			if !strings.HasPrefix(enc, DefaultKeyPrefix) {
				t.Fatalf("expected %s prefix, got %q", DefaultKeyPrefix, enc)
			}
			rec := SigningKeyRecord{KID: "kid-1", Algorithm: alg, EncryptedPrivateKey: enc}
			if _, err := ParseSigningKey(rec, box); err != nil {
				t.Fatalf("ParseSigningKey(%s) with matching kid: %v", alg, err)
			}
			tampered := rec
			tampered.KID = "kid-2"
			if _, err := ParseSigningKey(tampered, box); err == nil {
				t.Fatalf("expected AAD mismatch failure for %s when kid is tampered", alg)
			}
			if _, err := ParseSigningKey(rec, nil); err == nil {
				t.Fatalf("expected error decrypting %s envelope with nil SecretBox", alg)
			}
			plainRec := SigningKeyRecord{KID: "kid-legacy", Algorithm: alg, EncryptedPrivateKey: string(rawPEM)}
			if _, err := ParseSigningKey(plainRec, nil); err != nil {
				t.Fatalf("expected plaintext legacy parse for %s with nil SecretBox: %v", alg, err)
			}
		}
	})
}

func TestAuthorizeHooksAndIssueAuthorizationCode(t *testing.T) {
	clientSecret := "direct-issue-secret"
	client := &Client{
		ID:                "client-direct",
		Name:              "Direct App",
		SecretHash:        HashClientSecret(clientSecret),
		RedirectURIs:      []string{"https://app.example.test/cb"},
		SkipAuthorize:     true,
		IDTokenSigningAlg: AlgRS256,
	}

	var gotParams AuthorizeParams
	var hookErr error
	srv, ts, _ := mountTestIdP(t, Config{
		KeyStore:       &memKeyStore{},
		ClientStore:    &memClientStore{clients: map[string]*Client{client.ID: client}},
		SessionManager: newTestSessionManager(t, nil),
		SecretBox:      newTestSecretBox(t),
		Hooks: Hooks{
			BuildAuthorizeRedirect: func(_ *gin.Context, _ *Client, p AuthorizeParams) (string, error) {
				gotParams = p
				if hookErr != nil {
					return "", hookErr
				}
				return "https://panel.example.test/oauth2/mtnai/signup", nil
			},
		},
	})
	if err := srv.RotateKeys(context.Background()); err != nil {
		t.Fatalf("RotateKeys: %v", err)
	}

	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q := url.Values{
		"response_type": {"code"},
		"client_id":     {client.ID},
		"redirect_uri":  {"https://app.example.test/cb"},
		"state":         {"st-direct"},
		"scope":         {"openid email"},
		"prompt":        {"create"},
		"login_hint":    {"alice@example.test"},
	}
	resp, err := noRedirect.Get(ts.URL + "/v1/auth/oauth2?" + q.Encode())
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("unexpected authorize response status=%d cache=%q pragma=%q", resp.StatusCode, resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}
	if gotParams.Prompt != "create" || gotParams.LoginHint != "alice@example.test" {
		t.Fatalf("hook params = %+v", gotParams)
	}

	hookErr = &OAuthError{Code: "access_denied", Description: "blocked", Status: http.StatusForbidden}
	errResp, err := noRedirect.Get(ts.URL + "/v1/auth/oauth2?" + q.Encode())
	if err != nil {
		t.Fatalf("GET authorize error path: %v", err)
	}
	defer errResp.Body.Close()
	if errResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 from OAuthError hook, got %d", errResp.StatusCode)
	}
	hookErr = nil

	ctx := context.Background()
	if _, err := srv.IssueAuthorizationCode(ctx, IssueAuthCodeParams{
		Subject:  "sub-1",
		ClientID: client.ID,
		State:    "st-1",
	}); err == nil {
		t.Fatal("expected error when RedirectURI is empty")
	}
	if _, err := srv.IssueAuthorizationCode(ctx, IssueAuthCodeParams{
		Subject:     "sub-1",
		ClientID:    client.ID,
		RedirectURI: "https://evil.example/cb",
		State:       "st-1",
	}); err == nil {
		t.Fatal("expected error for unregistered RedirectURI")
	}

	verifier, challenge := auth.GeneratePKCE()
	authTime := time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Second)
	code, err := srv.IssueAuthorizationCode(ctx, IssueAuthCodeParams{
		Subject:             "sub-42",
		AuthTime:            authTime,
		ClientID:            client.ID,
		RedirectURI:         "https://app.example.test/cb",
		State:               "st-2",
		Scope:               "openid email",
		Nonce:               "nonce-42",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
	})
	if err != nil {
		t.Fatalf("IssueAuthorizationCode: %v", err)
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://app.example.test/cb"},
		"code_verifier": {verifier},
	}
	tokReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/auth/oauth2/token", strings.NewReader(form.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(client.ID, clientSecret)
	tokResp, err := http.DefaultClient.Do(tokReq)
	if err != nil {
		t.Fatalf("POST token: %v", err)
	}
	defer tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token status = %d", tokResp.StatusCode)
	}
	var tokBody struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&tokBody); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if err := auth.ValidateIDTokenWithIssuer(tokBody.IDToken, ts.URL+"/v1", client.ID, "nonce-42"); err != nil {
		t.Fatalf("ValidateIDTokenWithIssuer: %v", err)
	}
}
