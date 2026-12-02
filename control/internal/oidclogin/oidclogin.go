// Package oidclogin signs people in to the Control Tower through an OpenID
// Connect provider with the authorization code flow, PKCE and a nonce.
package oidclogin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/jfxdev/jolt/control/internal/config"
)

// discoveryRetry bounds how often an unreachable provider is asked again, so
// a burst of login attempts does not become a burst of outbound requests.
const discoveryRetry = 10 * time.Second

var (
	// ErrUnavailable means the provider could not be reached or discovered.
	ErrUnavailable = errors.New("identity provider unavailable")
	// ErrInvalidResponse means the provider answered with something that does
	// not prove who the person is.
	ErrInvalidResponse = errors.New("invalid identity provider response")
)

// Client is safe for concurrent use. Discovery happens on first use, so the
// Control Tower starts even while the provider is down.
type Client struct {
	cfg        *config.OIDC
	httpClient *http.Client

	mu          sync.Mutex
	provider    *oidc.Provider
	lastAttempt time.Time
	lastErr     error
}

func New(cfg *config.OIDC, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &Client{cfg: cfg, httpClient: httpClient}
}

func (c *Client) Config() *config.OIDC { return c.cfg }

func (c *Client) context(ctx context.Context) context.Context {
	ctx = oidc.ClientContext(ctx, c.httpClient)
	return context.WithValue(ctx, oauth2.HTTPClient, c.httpClient)
}

func (c *Client) discover(ctx context.Context) (*oidc.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil {
		return c.provider, nil
	}
	if !c.lastAttempt.IsZero() && time.Since(c.lastAttempt) < discoveryRetry {
		return nil, c.lastErr
	}
	c.lastAttempt = time.Now()
	// The provider keeps the HTTP client for later key fetches, but not the
	// request's deadline.
	discoveryCtx, cancel := context.WithTimeout(c.context(context.WithoutCancel(ctx)), 10*time.Second)
	defer cancel()
	provider, err := oidc.NewProvider(discoveryCtx, c.cfg.IssuerURL)
	if err != nil {
		c.lastErr = fmt.Errorf("%w: %v", ErrUnavailable, err)
		return nil, c.lastErr
	}
	c.provider, c.lastErr = provider, nil
	return provider, nil
}

func (c *Client) oauth2Config(provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     c.cfg.ClientID,
		ClientSecret: c.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  c.cfg.RedirectURL,
		Scopes:       c.cfg.Scopes,
	}
}

// AuthCodeURL is where the browser goes to sign in.
func (c *Client) AuthCodeURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	provider, err := c.discover(ctx)
	if err != nil {
		return "", err
	}
	return c.oauth2Config(provider).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

// Identity is a person the provider vouched for.
type Identity struct {
	Issuer   string
	Subject  string
	Username string
	Groups   []string
}

// Exchange redeems the authorization code and verifies the ID token it
// returns, including that it answers this login's nonce. Claims missing from
// the ID token are read from the userinfo endpoint, which some providers use
// for groups.
func (c *Client) Exchange(ctx context.Context, code, verifier, nonce string) (Identity, error) {
	provider, err := c.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	ctx = c.context(ctx)
	oauthConfig := c.oauth2Config(provider)
	token, err := oauthConfig.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		var retrieve *oauth2.RetrieveError
		if errors.As(err, &retrieve) {
			return Identity{}, fmt.Errorf("%w: token endpoint: %v", ErrInvalidResponse, err)
		}
		return Identity{}, fmt.Errorf("%w: token endpoint: %v", ErrUnavailable, err)
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	if rawIDToken == "" {
		return Identity{}, fmt.Errorf("%w: no id_token", ErrInvalidResponse)
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: c.cfg.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	if idToken.Nonce == "" || idToken.Nonce != nonce {
		return Identity{}, fmt.Errorf("%w: nonce mismatch", ErrInvalidResponse)
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
	}
	identity := Identity{Issuer: idToken.Issuer, Subject: idToken.Subject}
	// The configured claim wins wherever it is found; the email address is
	// only a fallback once both the ID token and userinfo lack it.
	username := stringClaim(claims, c.cfg.UsernameClaim)
	email := stringClaim(claims, "email")
	groups, hasGroups := stringsClaim(claims, c.cfg.GroupsClaim)
	if username == "" || !hasGroups {
		info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err != nil {
			return Identity{}, fmt.Errorf("%w: userinfo: %v", ErrUnavailable, err)
		}
		if info.Subject != idToken.Subject {
			return Identity{}, fmt.Errorf("%w: userinfo subject mismatch", ErrInvalidResponse)
		}
		var infoClaims map[string]any
		if err := info.Claims(&infoClaims); err != nil {
			return Identity{}, fmt.Errorf("%w: %v", ErrInvalidResponse, err)
		}
		if username == "" {
			username = stringClaim(infoClaims, c.cfg.UsernameClaim)
		}
		if email == "" {
			email = stringClaim(infoClaims, "email")
		}
		if !hasGroups {
			groups, _ = stringsClaim(infoClaims, c.cfg.GroupsClaim)
		}
	}
	if username == "" && email != "" {
		username, _, _ = strings.Cut(email, "@")
	}
	identity.Username, identity.Groups = username, groups
	return identity, nil
}

func stringClaim(claims map[string]any, name string) string {
	value, _ := claims[name].(string)
	return strings.TrimSpace(value)
}

// stringsClaim accepts a JSON array of strings or a single string.
func stringsClaim(claims map[string]any, name string) ([]string, bool) {
	switch value := claims[name].(type) {
	case []any:
		var values []string
		for _, item := range value {
			if text, ok := item.(string); ok && text != "" {
				values = append(values, text)
			}
		}
		return values, true
	case string:
		if value == "" {
			return nil, true
		}
		return []string{value}, true
	default:
		return nil, false
	}
}

// Access is what a person's groups grant.
type Access struct {
	Role    string
	RoleIDs []string
}

// MapGroups turns provider groups into a role and custom roles. It reports
// false when no group is mapped: such a person may not sign in.
func MapGroups(cfg *config.OIDC, groups []string) (Access, bool) {
	var access Access
	for _, group := range groups {
		switch {
		case slices.Contains(cfg.AdminGroups, group):
			access.Role = "admin"
		case slices.Contains(cfg.OperatorGroups, group) && access.Role == "":
			access.Role = "operator"
		}
		for _, role := range cfg.RoleMappings[group] {
			if !slices.Contains(access.RoleIDs, role) {
				access.RoleIDs = append(access.RoleIDs, role)
			}
		}
	}
	if access.Role == "" && len(access.RoleIDs) > 0 {
		access.Role = "operator"
	}
	slices.Sort(access.RoleIDs)
	return access, access.Role != ""
}

// Username makes a Control Tower username out of the provider's: characters
// outside letters, digits, dot, underscore and hyphen become underscores. It
// returns "" when the result is too short.
func Username(raw string) string {
	var builder strings.Builder
	for _, character := range strings.TrimSpace(raw) {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			builder.WriteRune(character)
		} else {
			builder.WriteByte('_')
		}
		if builder.Len() == 64 {
			break
		}
	}
	if builder.Len() < 3 {
		return ""
	}
	return builder.String()
}

// NewVerifier returns a fresh PKCE code verifier.
func NewVerifier() string { return oauth2.GenerateVerifier() }
