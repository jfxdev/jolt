package httpapi

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jfxdev/jolt/control/internal/config"
	"github.com/jfxdev/jolt/control/internal/oidclogin"
	"github.com/jfxdev/jolt/control/internal/security"
	"github.com/jfxdev/jolt/control/internal/store"
)

const (
	oidcStateCookie = "jolt_oidc_state"
	oidcStateTTL    = 10 * time.Minute
	oidcLoginPath   = "/api/v1/control-tower/auth/oidc/login"
)

// authOptions tells the login page which ways to sign in exist. It is public:
// the page needs it before anyone has a session.
func (s *Server) authOptions(w http.ResponseWriter, r *http.Request) {
	oidc := map[string]any{"enabled": false}
	if s.oidc != nil {
		oidc = map[string]any{"enabled": true, "display_name": s.oidc.Config().DisplayName, "login_url": oidcLoginPath}
	}
	writeJSON(w, http.StatusOK, map[string]any{"password": true, "oidc": oidc})
}

// oidcLogin sends the browser to the identity provider. The state travels in
// a SameSite=Lax cookie because the provider's redirect back is a cross-site
// navigation, which does not carry the Strict session cookie.
func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		writeError(w, r, http.StatusNotFound, "oidc_disabled", "Login por SSO não está configurado.")
		return
	}
	if s.config.SecureCookies && !requestIsSecureContext(r) {
		s.log.Error("refusing to start single sign-on over plaintext HTTP",
			"host", r.Host,
			"hint", "serve the Control Tower over HTTPS, or set CONTROL_TOWER_SECURE_COOKIES=false on a trusted network")
		redirectToLogin(w, r, "insecure_transport")
		return
	}
	state, stateDigest, err := security.RandomToken()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	nonce, _, err := security.RandomToken()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	verifier := oidclogin.NewVerifier()
	authURL, err := s.oidc.AuthCodeURL(r.Context(), state, nonce, verifier)
	if err != nil {
		s.log.Warn("single sign-on provider unavailable", "error", err)
		redirectToLogin(w, r, "oidc_unavailable")
		return
	}
	now := time.Now().UTC()
	if err := s.store.CreateOIDCLoginState(r.Context(), stateDigest, store.OIDCLoginState{
		Nonce: nonce, CodeVerifier: verifier, ReturnTo: safeReturnTo(r.URL.Query().Get("return_to")), ExpiresAt: now.Add(oidcStateTTL),
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: state, Path: config.OIDCCallbackPath, MaxAge: int(oidcStateTTL.Seconds()),
		HttpOnly: true, Secure: s.config.SecureCookies, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

// oidcCallback finishes the login the provider sent back. Every failure sends
// the browser to the login page with a short code; the details stay in the
// log and the audit trail.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		writeError(w, r, http.StatusNotFound, "oidc_disabled", "Login por SSO não está configurado.")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: "", Path: config.OIDCCallbackPath, MaxAge: -1,
		HttpOnly: true, Secure: s.config.SecureCookies, SameSite: http.SameSiteLaxMode,
	})
	detail := map[string]any{"method": "oidc"}
	deny := func(code, reason string, err error) {
		detail["reason"] = reason
		attributes := []any{"code", code, "reason", reason}
		if err != nil {
			attributes = append(attributes, "error", err)
		}
		s.log.Warn("single sign-on login denied", attributes...)
		s.registry.Inc("jolt_control_login_failures_total")
		_ = s.store.AuditWithDetail(r.Context(), "", "user", "login", "control-tower", "denied",
			r.Header.Get("X-Correlation-ID"), clientIP(r), detail)
		redirectToLogin(w, r, code)
	}
	query := r.URL.Query()
	state := query.Get("state")
	cookie, err := r.Cookie(oidcStateCookie)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		deny("oidc_state_invalid", "state_mismatch", nil)
		return
	}
	now := time.Now().UTC()
	login, err := s.store.ConsumeOIDCLoginState(r.Context(), security.Digest(state), now)
	if err != nil {
		deny("oidc_state_invalid", "state_unknown_or_expired", err)
		return
	}
	if providerError := query.Get("error"); providerError != "" {
		deny("oidc_denied", "provider_error:"+truncate(providerError, 64), nil)
		return
	}
	code := query.Get("code")
	if code == "" {
		deny("oidc_failed", "missing_code", nil)
		return
	}
	identity, err := s.oidc.Exchange(r.Context(), code, login.CodeVerifier, login.Nonce)
	if err != nil {
		if errors.Is(err, oidclogin.ErrUnavailable) {
			deny("oidc_unavailable", "provider_unavailable", err)
		} else {
			deny("oidc_failed", "invalid_provider_response", err)
		}
		return
	}
	detail["issuer"], detail["subject"] = identity.Issuer, identity.Subject
	access, ok := oidclogin.MapGroups(s.oidc.Config(), identity.Groups)
	if !ok {
		deny("oidc_no_access", "no_mapped_group", nil)
		return
	}
	username := oidclogin.Username(identity.Username)
	if username == "" {
		deny("oidc_failed", "invalid_username", nil)
		return
	}
	detail["username"] = username
	user, created, err := s.store.ProvisionOIDCUser(r.Context(), store.OIDCIdentity{
		Issuer: identity.Issuer, Subject: identity.Subject, Username: username, Role: access.Role,
		RoleIDs: access.RoleIDs, ManagedRoleIDs: s.oidc.Config().MappedRoleIDs(),
	}, randomID("usr"), now)
	switch {
	case errors.Is(err, store.ErrConflict):
		deny("oidc_username_conflict", "username_taken", nil)
		return
	case errors.Is(err, store.ErrUserDisabled):
		deny("oidc_disabled_user", "user_disabled", nil)
		return
	case errors.Is(err, store.ErrLastAdmin):
		deny("oidc_failed", "last_admin", nil)
		return
	case err != nil:
		deny("oidc_failed", "provision_failed", err)
		return
	}
	if created {
		_ = s.store.AuditWithDetail(r.Context(), user.ID, "user", "create", "control-tower/users/"+user.ID, "allowed",
			r.Header.Get("X-Correlation-ID"), clientIP(r), detail)
	}
	if err := s.startUserSession(w, r, user); err != nil {
		if errors.Is(err, errInsecureTransport) {
			redirectToLogin(w, r, "insecure_transport")
			return
		}
		deny("oidc_failed", "session_failed", err)
		return
	}
	_ = s.store.AuditWithDetail(r.Context(), user.ID, "user", "login", "control-tower", "allowed",
		r.Header.Get("X-Correlation-ID"), clientIP(r), detail)
	http.Redirect(w, r, login.ReturnTo, http.StatusFound)
}

func redirectToLogin(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}

// safeReturnTo keeps the redirect after login on this origin: only an
// absolute path is accepted, never a scheme-relative or backslash form a
// browser would read as another host.
func safeReturnTo(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.ContainsAny(raw, "\\\r\n\t") || strings.HasPrefix(raw, "/api/") {
		return "/"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return "/"
	}
	return raw
}

func truncate(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}
