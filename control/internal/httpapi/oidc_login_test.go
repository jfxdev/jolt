package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/jfxdev/jolt/control/internal/config"
	"github.com/jfxdev/jolt/control/internal/store"
)

// fakeIdP is a minimal OpenID provider: discovery, keys, a token endpoint that
// checks PKCE, and userinfo.
type fakeIdP struct {
	t      *testing.T
	server *httptest.Server
	key    *rsa.PrivateKey

	mu        sync.Mutex
	challenge string
	nonce     string
	// claims are added to the ID token; userinfo answers userinfoClaims.
	claims         map[string]any
	userinfoClaims map[string]any
	audience       string
	nonceOverride  string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeIdP{t: t, key: key, audience: "jolt"}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                                idp.server.URL,
			"authorization_endpoint":                idp.server.URL + "/authorize",
			"token_endpoint":                        idp.server.URL + "/token",
			"jwks_uri":                              idp.server.URL + "/jwks",
			"userinfo_endpoint":                     idp.server.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Use: "sig", Algorithm: "RS256"}}})
	})
	mux.HandleFunc("POST /token", idp.token)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		idp.mu.Lock()
		defer idp.mu.Unlock()
		writeJSON(w, http.StatusOK, idp.userinfoClaims)
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	if err := r.ParseForm(); err != nil || r.PostForm.Get("code") != "good-code" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != idp.challenge {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "pkce"})
		return
	}
	nonce := idp.nonce
	if idp.nonceOverride != "" {
		nonce = idp.nonceOverride
	}
	claims := map[string]any{
		"iss": idp.server.URL, "sub": "person-1", "aud": idp.audience, "nonce": nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}
	for name, value := range idp.claims {
		claims[name] = value
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: idp.key}, (&jose.SignerOptions{}).WithHeader("kid", "k").WithType("JWT"))
	if err != nil {
		idp.t.Error(err)
		return
	}
	idToken, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		idp.t.Error(err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": "access-token", "token_type": "Bearer", "id_token": idToken, "expires_in": 60})
}

type oidcFixture struct {
	idp     *fakeIdP
	handler http.Handler
	storage *store.Store
	session string
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	idp := newFakeIdP(t)
	handler, storage, session := testUserHandlerConfigured(t, store.User{ID: "admin-1", Username: "admin", Role: "admin", Enabled: true}, nil, func(cfg *config.Config) {
		cfg.OIDC = &config.OIDC{
			IssuerURL: idp.server.URL, ClientID: "jolt", ClientSecret: "secret", RedirectURL: "http://localhost" + config.OIDCCallbackPath,
			DisplayName: "Pocket ID", Scopes: []string{"openid", "profile", "groups"}, UsernameClaim: "preferred_username", GroupsClaim: "groups",
			AdminGroups: []string{"admins"}, OperatorGroups: []string{"people"},
		}
	})
	return &oidcFixture{idp: idp, handler: handler, storage: storage, session: session}
}

// begin starts a login and returns the state cookie and the state the
// provider was given.
func (f *oidcFixture) begin(t *testing.T, returnTo string) (*http.Cookie, string) {
	t.Helper()
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/control-tower/auth/oidc/login?return_to="+url.QueryEscape(returnTo), nil))
	if response.Code != http.StatusFound {
		t.Fatalf("login status = %d body = %s", response.Code, response.Body.String())
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(location.String(), f.idp.server.URL+"/authorize?") {
		t.Fatalf("location = %q", response.Header().Get("Location"))
	}
	query := location.Query()
	if query.Get("code_challenge_method") != "S256" || query.Get("client_id") != "jolt" || query.Get("nonce") == "" ||
		query.Get("redirect_uri") != "http://localhost"+config.OIDCCallbackPath {
		t.Fatalf("authorize query = %v", query)
	}
	f.idp.mu.Lock()
	f.idp.challenge, f.idp.nonce = query.Get("code_challenge"), query.Get("nonce")
	f.idp.mu.Unlock()
	var cookie *http.Cookie
	for _, candidate := range response.Result().Cookies() {
		if candidate.Name == oidcStateCookie {
			cookie = candidate
		}
	}
	if cookie == nil || cookie.Value != query.Get("state") || cookie.SameSite != http.SameSiteLaxMode || !cookie.HttpOnly || cookie.Path != config.OIDCCallbackPath {
		t.Fatalf("state cookie = %+v", cookie)
	}
	return cookie, query.Get("state")
}

func (f *oidcFixture) callback(t *testing.T, cookie *http.Cookie, query string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, config.OIDCCallbackPath+"?"+query, nil)
	if cookie != nil {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, request)
	return response
}

func sessionFrom(response *httptest.ResponseRecorder) string {
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == sessionCookie && cookie.Value != "" {
			return cookie.Value
		}
	}
	return ""
}

func TestOIDCLoginCreatesAccountAndSession(t *testing.T) {
	f := newOIDCFixture(t)
	f.idp.claims = map[string]any{"preferred_username": "Alice Doe", "groups": []string{"people", "admins"}}
	cookie, state := f.begin(t, "/nodes/n1?tab=files")
	response := f.callback(t, cookie, "code=good-code&state="+url.QueryEscape(state))
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/nodes/n1?tab=files" {
		t.Fatalf("callback status = %d location = %q", response.Code, response.Header().Get("Location"))
	}
	session := sessionFrom(response)
	if session == "" {
		t.Fatal("no session cookie")
	}
	me := httptest.NewRecorder()
	f.handler.ServeHTTP(me, authenticatedRequest(http.MethodGet, "/api/v1/control-tower/auth/me", session, nil))
	var body struct {
		User map[string]any `json:"user"`
	}
	if err := json.Unmarshal(me.Body.Bytes(), &body); err != nil || me.Code != http.StatusOK {
		t.Fatalf("me = %d %s", me.Code, me.Body.String())
	}
	if body.User["username"] != "Alice_Doe" || body.User["role"] != "admin" || body.User["auth_source"] != "oidc" {
		t.Fatalf("user = %v", body.User)
	}
	events, _, err := f.storage.ListAuditEvents(context.Background(), store.AuditQuery{Action: "login", Result: "allowed"})
	if err != nil || len(events) != 1 || events[0].Detail["method"] != "oidc" || events[0].Detail["subject"] != "person-1" {
		t.Fatalf("audit = %+v, %v", events, err)
	}

	// A password cannot be set on a single sign-on account.
	update := httptest.NewRecorder()
	f.handler.ServeHTTP(update, authenticatedRequest(http.MethodPatch, "/api/v1/control-tower/users/"+body.User["user_id"].(string), f.session,
		[]byte(`{"password":"a-long-enough-password"}`)))
	if update.Code != http.StatusBadRequest || !strings.Contains(update.Body.String(), "password_not_applicable") {
		t.Fatalf("password update = %d %s", update.Code, update.Body.String())
	}

	// The state is spent.
	if replay := f.callback(t, cookie, "code=good-code&state="+url.QueryEscape(state)); replay.Header().Get("Location") != "/login?error=oidc_state_invalid" {
		t.Fatalf("replay location = %q", replay.Header().Get("Location"))
	}
}

func TestOIDCLoginReadsGroupsFromUserinfo(t *testing.T) {
	f := newOIDCFixture(t)
	f.idp.claims = map[string]any{"email": "bob@example.com"}
	f.idp.userinfoClaims = map[string]any{"sub": "person-1", "groups": []string{"people"}}
	cookie, state := f.begin(t, "")
	response := f.callback(t, cookie, "code=good-code&state="+url.QueryEscape(state))
	if response.Header().Get("Location") != "/" || sessionFrom(response) == "" {
		t.Fatalf("callback location = %q", response.Header().Get("Location"))
	}
	user, err := f.storage.UserByUsername(context.Background(), "bob")
	if err != nil || user.Role != "operator" {
		t.Fatalf("user = %+v, %v", user, err)
	}
}

func TestOIDCLoginPrefersUsernameClaimFromUserinfoOverEmail(t *testing.T) {
	f := newOIDCFixture(t)
	// The email's local part is the bootstrap admin's name; the configured
	// claim, only in userinfo, must win over it.
	f.idp.claims = map[string]any{"email": "admin@example.com", "groups": []string{"people"}}
	f.idp.userinfoClaims = map[string]any{"sub": "person-1", "preferred_username": "carol"}
	cookie, state := f.begin(t, "")
	response := f.callback(t, cookie, "code=good-code&state="+url.QueryEscape(state))
	if response.Header().Get("Location") != "/" || sessionFrom(response) == "" {
		t.Fatalf("callback location = %q", response.Header().Get("Location"))
	}
	if user, err := f.storage.UserByUsername(context.Background(), "carol"); err != nil || user.Role != "operator" {
		t.Fatalf("user = %+v, %v", user, err)
	}
}

func TestOIDCLoginRejections(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare   func(*fakeIdP)
		cookie    bool
		query     func(state string) string
		errorCode string
	}{
		"missing state cookie": {cookie: false, errorCode: "oidc_state_invalid"},
		"state mismatch":       {cookie: true, query: func(string) string { return "code=good-code&state=other" }, errorCode: "oidc_state_invalid"},
		"provider error":       {cookie: true, query: func(state string) string { return "error=access_denied&state=" + state }, errorCode: "oidc_denied"},
		"bad code":             {cookie: true, query: func(state string) string { return "code=bad&state=" + state }, errorCode: "oidc_failed"},
		"nonce mismatch":       {cookie: true, prepare: func(idp *fakeIdP) { idp.nonceOverride = "other" }, errorCode: "oidc_failed"},
		"wrong audience":       {cookie: true, prepare: func(idp *fakeIdP) { idp.audience = "someone-else" }, errorCode: "oidc_failed"},
		"no mapped group": {cookie: true, prepare: func(idp *fakeIdP) {
			idp.claims = map[string]any{"preferred_username": "eve", "groups": []string{"strangers"}}
		}, errorCode: "oidc_no_access"},
		"username taken": {cookie: true, prepare: func(idp *fakeIdP) {
			idp.claims = map[string]any{"preferred_username": "admin", "groups": []string{"admins"}}
		}, errorCode: "oidc_username_conflict"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOIDCFixture(t)
			f.idp.claims = map[string]any{"preferred_username": "eve", "groups": []string{"people"}}
			if tc.prepare != nil {
				tc.prepare(f.idp)
			}
			cookie, state := f.begin(t, "/")
			query := "code=good-code&state=" + url.QueryEscape(state)
			if tc.query != nil {
				query = tc.query(url.QueryEscape(state))
			}
			if !tc.cookie {
				cookie = nil
			}
			response := f.callback(t, cookie, query)
			if response.Code != http.StatusFound || response.Header().Get("Location") != "/login?error="+tc.errorCode {
				t.Fatalf("status = %d location = %q", response.Code, response.Header().Get("Location"))
			}
			if sessionFrom(response) != "" {
				t.Fatal("session issued on a rejected login")
			}
			if _, err := f.storage.UserByUsername(context.Background(), "eve"); err == nil {
				t.Fatal("account created on a rejected login")
			}
			events, _, _ := f.storage.ListAuditEvents(context.Background(), store.AuditQuery{Action: "login", Result: "denied"})
			if len(events) != 1 || events[0].Detail["method"] != "oidc" {
				t.Fatalf("audit = %+v", events)
			}
		})
	}
}

func TestAuthOptions(t *testing.T) {
	f := newOIDCFixture(t)
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/control-tower/auth/options", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"display_name":"Pocket ID"`) ||
		!strings.Contains(response.Body.String(), `"login_url":"/api/v1/control-tower/auth/oidc/login"`) {
		t.Fatalf("options = %d %s", response.Code, response.Body.String())
	}

	handler, _, _ := testUserHandler(t, store.User{ID: "admin-1", Username: "admin", Role: "admin", Enabled: true})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/control-tower/auth/options", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"oidc":{"enabled":false}`) {
		t.Fatalf("options without oidc = %d %s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/control-tower/auth/oidc/login", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("login without oidc = %d", response.Code)
	}
}

func TestOIDCLoginReportsUnavailableProvider(t *testing.T) {
	idp := newFakeIdP(t)
	idp.server.Close()
	handler, _, _ := testUserHandlerConfigured(t, store.User{ID: "admin-1", Username: "admin", Role: "admin", Enabled: true}, nil, func(cfg *config.Config) {
		cfg.OIDC = &config.OIDC{IssuerURL: idp.server.URL, ClientID: "jolt", Scopes: []string{"openid"}, AdminGroups: []string{"admins"}}
	})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/control-tower/auth/oidc/login", nil))
	if response.Code != http.StatusFound || response.Header().Get("Location") != "/login?error=oidc_unavailable" {
		t.Fatalf("status = %d location = %q", response.Code, response.Header().Get("Location"))
	}
}

func TestSafeReturnTo(t *testing.T) {
	for input, want := range map[string]string{
		"":                       "/",
		"/nodes?x=1":             "/nodes?x=1",
		"//evil.example":         "/",
		"/\\evil.example":        "/",
		"https://evil.example/":  "/",
		"nodes":                  "/",
		"/api/v1/control-tower":  "/",
		"/ok\r\nSet-Cookie: x=y": "/",
	} {
		if got := safeReturnTo(input); got != want {
			t.Errorf("safeReturnTo(%q) = %q, want %q", input, got, want)
		}
	}
}
