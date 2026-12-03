package oidclogin

import (
	"slices"
	"testing"

	"github.com/jfxdev/jolt/control/internal/config"
)

func TestMapGroups(t *testing.T) {
	cfg := &config.OIDC{
		AdminGroups:    []string{"admins"},
		OperatorGroups: []string{"people"},
		RoleMappings:   map[string][]string{"media": {"role_media"}, "backup": {"role_backup", "role_media"}},
	}
	for name, tc := range map[string]struct {
		groups []string
		role   string
		roles  []string
		ok     bool
	}{
		"none":              {groups: nil, ok: false},
		"unmapped":          {groups: []string{"strangers"}, ok: false},
		"operator":          {groups: []string{"people"}, role: "operator", ok: true},
		"admin wins":        {groups: []string{"admins", "people"}, role: "admin", ok: true},
		"admin wins later":  {groups: []string{"people", "admins"}, role: "admin", ok: true},
		"role implies op":   {groups: []string{"backup"}, role: "operator", roles: []string{"role_backup", "role_media"}, ok: true},
		"roles deduplicate": {groups: []string{"media", "backup", "admins"}, role: "admin", roles: []string{"role_backup", "role_media"}, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			access, ok := MapGroups(cfg, tc.groups)
			if ok != tc.ok || access.Role != tc.role || !slices.Equal(access.RoleIDs, tc.roles) {
				t.Fatalf("access = %+v, ok = %v", access, ok)
			}
		})
	}
}

func TestUsername(t *testing.T) {
	for input, want := range map[string]string{
		"alice":        "alice",
		" João Silva ": "Jo_o_Silva",
		"a.b-c_d":      "a.b-c_d",
		"ab":           "",
		"":             "",
		"x@y.z":        "x_y.z",
	} {
		if got := Username(input); got != want {
			t.Errorf("Username(%q) = %q, want %q", input, got, want)
		}
	}
	long := Username(string(slices.Repeat([]byte("a"), 100)))
	if len(long) != 64 {
		t.Fatalf("long username length = %d", len(long))
	}
}

func TestStringsClaim(t *testing.T) {
	if values, ok := stringsClaim(map[string]any{"g": []any{"a", 1, "", "b"}}, "g"); !ok || !slices.Equal(values, []string{"a", "b"}) {
		t.Fatalf("array claim = %v %v", values, ok)
	}
	if values, ok := stringsClaim(map[string]any{"g": "a"}, "g"); !ok || !slices.Equal(values, []string{"a"}) {
		t.Fatalf("string claim = %v %v", values, ok)
	}
	if _, ok := stringsClaim(map[string]any{}, "g"); ok {
		t.Fatal("missing claim reported present")
	}
}
