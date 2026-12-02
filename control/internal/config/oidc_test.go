package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func setBaseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CONTROL_TOWER_ADMIN_PASSWORD", "a-secure-admin-password")
	t.Setenv("CONTROL_TOWER_DB_ENCRYPTION_KEY", "a-secure-encryption-key-that-is-long-enough")
}

func TestOIDCDisabledByDefault(t *testing.T) {
	setBaseEnv(t)
	cfg, err := Load()
	if err != nil || cfg.OIDC != nil {
		t.Fatalf("oidc = %+v, err = %v", cfg.OIDC, err)
	}
	t.Setenv("CONTROL_TOWER_OIDC_ADMIN_GROUPS", "admins")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "requires CONTROL_TOWER_OIDC_ISSUER_URL") {
		t.Fatalf("group mapping without issuer accepted: %v", err)
	}
}

func TestOIDCConfiguration(t *testing.T) {
	setBaseEnv(t)
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte("client-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CONTROL_TOWER_PUBLIC_BASE_URL", "https://jolt.example.com/")
	t.Setenv("CONTROL_TOWER_OIDC_ISSUER_URL", "https://id.example.com")
	t.Setenv("CONTROL_TOWER_OIDC_CLIENT_ID", "jolt")
	t.Setenv("CONTROL_TOWER_OIDC_CLIENT_SECRET_FILE", secretFile)
	t.Setenv("CONTROL_TOWER_OIDC_DISPLAY_NAME", "Pocket ID")
	t.Setenv("CONTROL_TOWER_OIDC_ADMIN_GROUPS", "jolt-admins, ops")
	t.Setenv("CONTROL_TOWER_OIDC_ROLE_MAPPINGS", "media=role_media, media=role_read,backup=role_read")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	oidc := cfg.OIDC
	if oidc == nil || oidc.IssuerURL != "https://id.example.com" || oidc.ClientSecret != "client-secret" ||
		oidc.RedirectURL != "https://jolt.example.com/api/v1/control-tower/auth/oidc/callback" || oidc.DisplayName != "Pocket ID" ||
		!slices.Equal(oidc.AdminGroups, []string{"jolt-admins", "ops"}) || !slices.Equal(oidc.Scopes, []string{"openid", "profile", "email", "groups"}) ||
		oidc.UsernameClaim != "preferred_username" || oidc.GroupsClaim != "groups" {
		t.Fatalf("unexpected oidc config: %+v", oidc)
	}
	if !slices.Equal(oidc.RoleMappings["media"], []string{"role_media", "role_read"}) || !slices.Equal(oidc.MappedRoleIDs(), []string{"role_media", "role_read"}) {
		t.Fatalf("unexpected role mappings: %+v", oidc.RoleMappings)
	}
}

func TestOIDCConfigurationRejectsIncompleteSetups(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"plain http issuer":  {"CONTROL_TOWER_OIDC_ISSUER_URL": "http://id.example.com"},
		"missing client id":  {"CONTROL_TOWER_OIDC_CLIENT_ID": ""},
		"missing public url": {"CONTROL_TOWER_PUBLIC_BASE_URL": ""},
		"no group mapping":   {"CONTROL_TOWER_OIDC_ADMIN_GROUPS": ""},
		"scopes sans openid": {"CONTROL_TOWER_OIDC_SCOPES": "profile groups"},
		"bad role mapping":   {"CONTROL_TOWER_OIDC_ROLE_MAPPINGS": "media"},
	} {
		t.Run(name, func(t *testing.T) {
			setBaseEnv(t)
			t.Setenv("CONTROL_TOWER_PUBLIC_BASE_URL", "https://jolt.example.com")
			t.Setenv("CONTROL_TOWER_OIDC_ISSUER_URL", "https://id.example.com")
			t.Setenv("CONTROL_TOWER_OIDC_CLIENT_ID", "jolt")
			t.Setenv("CONTROL_TOWER_OIDC_ADMIN_GROUPS", "admins")
			for key, value := range env {
				t.Setenv(key, value)
			}
			if _, err := Load(); err == nil {
				t.Fatal("configuration accepted")
			}
		})
	}
}

func TestOIDCAllowsLoopbackHTTPIssuer(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("CONTROL_TOWER_PUBLIC_BASE_URL", "http://localhost:8090")
	t.Setenv("CONTROL_TOWER_OIDC_ISSUER_URL", "http://127.0.0.1:1411")
	t.Setenv("CONTROL_TOWER_OIDC_CLIENT_ID", "jolt")
	t.Setenv("CONTROL_TOWER_OIDC_OPERATOR_GROUPS", "people")
	if cfg, err := Load(); err != nil || cfg.OIDC == nil {
		t.Fatalf("loopback issuer rejected: %v", err)
	}
}
