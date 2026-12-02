package config

import (
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
)

// OIDCCallbackPath is where the identity provider sends the browser back. The
// redirect URI registered with the provider is the public base URL followed by
// this path.
const OIDCCallbackPath = "/api/v1/control-tower/auth/oidc/callback"

// OIDC configures single sign-on for people through an OpenID Connect
// provider. Accounts are created on first login and their access follows the
// provider's groups on every login.
type OIDC struct {
	IssuerURL     string
	ClientID      string
	ClientSecret  string `json:"-"`
	RedirectURL   string
	DisplayName   string
	Scopes        []string
	UsernameClaim string
	GroupsClaim   string
	// AdminGroups and OperatorGroups give the built-in role. A person in no
	// mapped group cannot sign in.
	AdminGroups    []string
	OperatorGroups []string
	// RoleMappings maps a provider group to the custom roles it grants. Being
	// in one of these groups also grants the operator role.
	RoleMappings map[string][]string
}

// MappedRoleIDs lists every custom role the provider manages, so a login can
// remove the ones a person no longer holds without touching roles given by
// hand.
func (o *OIDC) MappedRoleIDs() []string {
	var ids []string
	for _, roles := range o.RoleMappings {
		for _, role := range roles {
			if !slices.Contains(ids, role) {
				ids = append(ids, role)
			}
		}
	}
	slices.Sort(ids)
	return ids
}

// loadOIDC returns nil when CONTROL_TOWER_OIDC_ISSUER_URL is unset.
func loadOIDC(publicBaseURL string) (*OIDC, error) {
	issuer := strings.TrimSpace(os.Getenv("CONTROL_TOWER_OIDC_ISSUER_URL"))
	if issuer == "" {
		for _, name := range []string{"CONTROL_TOWER_OIDC_CLIENT_ID", "CONTROL_TOWER_OIDC_ADMIN_GROUPS", "CONTROL_TOWER_OIDC_OPERATOR_GROUPS", "CONTROL_TOWER_OIDC_ROLE_MAPPINGS"} {
			if strings.TrimSpace(os.Getenv(name)) != "" {
				return nil, errors.New(name + " requires CONTROL_TOWER_OIDC_ISSUER_URL")
			}
		}
		return nil, nil
	}
	parsed, err := url.Parse(issuer)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()))) {
		return nil, errors.New("CONTROL_TOWER_OIDC_ISSUER_URL must be an https URL without credentials")
	}
	if publicBaseURL == "" {
		return nil, errors.New("CONTROL_TOWER_OIDC_ISSUER_URL requires CONTROL_TOWER_PUBLIC_BASE_URL")
	}
	cfg := &OIDC{
		// The issuer is compared byte for byte with the iss claim, so it is kept
		// exactly as configured.
		IssuerURL:      issuer,
		ClientID:       value("CONTROL_TOWER_OIDC_CLIENT_ID", ""),
		RedirectURL:    publicBaseURL + OIDCCallbackPath,
		DisplayName:    value("CONTROL_TOWER_OIDC_DISPLAY_NAME", "SSO"),
		Scopes:         strings.Fields(value("CONTROL_TOWER_OIDC_SCOPES", "openid profile email groups")),
		UsernameClaim:  value("CONTROL_TOWER_OIDC_USERNAME_CLAIM", "preferred_username"),
		GroupsClaim:    value("CONTROL_TOWER_OIDC_GROUPS_CLAIM", "groups"),
		AdminGroups:    csvValues(os.Getenv("CONTROL_TOWER_OIDC_ADMIN_GROUPS")),
		OperatorGroups: csvValues(os.Getenv("CONTROL_TOWER_OIDC_OPERATOR_GROUPS")),
	}
	if cfg.ClientID == "" {
		return nil, errors.New("CONTROL_TOWER_OIDC_ISSUER_URL requires CONTROL_TOWER_OIDC_CLIENT_ID")
	}
	if cfg.ClientSecret, err = SecretValue("CONTROL_TOWER_OIDC_CLIENT_SECRET"); err != nil {
		return nil, err
	}
	if !slices.Contains(cfg.Scopes, "openid") {
		return nil, errors.New("CONTROL_TOWER_OIDC_SCOPES must include openid")
	}
	if len(cfg.DisplayName) > 64 {
		return nil, errors.New("CONTROL_TOWER_OIDC_DISPLAY_NAME must contain at most 64 characters")
	}
	if cfg.RoleMappings, err = parseRoleMappings(os.Getenv("CONTROL_TOWER_OIDC_ROLE_MAPPINGS")); err != nil {
		return nil, err
	}
	if len(cfg.AdminGroups) == 0 && len(cfg.OperatorGroups) == 0 && len(cfg.RoleMappings) == 0 {
		return nil, errors.New("CONTROL_TOWER_OIDC_ISSUER_URL requires at least one of CONTROL_TOWER_OIDC_ADMIN_GROUPS, CONTROL_TOWER_OIDC_OPERATOR_GROUPS or CONTROL_TOWER_OIDC_ROLE_MAPPINGS")
	}
	return cfg, nil
}

// parseRoleMappings reads "group=role_id,group=role_id". A group may appear
// more than once to grant several roles.
func parseRoleMappings(raw string) (map[string][]string, error) {
	mappings := map[string][]string{}
	for _, part := range csvValues(raw) {
		group, role, ok := strings.Cut(part, "=")
		group, role = strings.TrimSpace(group), strings.TrimSpace(role)
		if !ok || group == "" || role == "" {
			return nil, errors.New("CONTROL_TOWER_OIDC_ROLE_MAPPINGS must hold group=role_id pairs")
		}
		if !slices.Contains(mappings[group], role) {
			mappings[group] = append(mappings[group], role)
		}
	}
	if len(mappings) == 0 {
		return nil, nil
	}
	return mappings, nil
}

func csvValues(raw string) []string {
	var values []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			values = append(values, trimmed)
		}
	}
	return values
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}
