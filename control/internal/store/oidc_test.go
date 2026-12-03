package store

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jfxdev/jolt/control/internal/security"
)

func openOIDCTestStore(t *testing.T) *Store {
	t.Helper()
	storage, err := Open(filepath.Join(t.TempDir(), "control.db"), testDatabaseKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storage.Close() })
	return storage
}

func TestProvisionOIDCUserCreatesAndSyncsAccess(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	now := time.Now().UTC()
	for _, id := range []string{"role_media", "role_backup", "role_manual"} {
		if err := storage.CreateRole(ctx, Role{ID: id, Name: id, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.EnsureAdmin(ctx, "usr_admin", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	identity := OIDCIdentity{Issuer: "https://id.example.com", Subject: "sub-1", Username: "alice", Role: "operator",
		RoleIDs: []string{"role_media", "role_missing"}}
	user, created, err := storage.ProvisionOIDCUser(ctx, identity, "usr_alice", now)
	if err != nil || !created || user.ID != "usr_alice" || user.AuthSource != AuthSourceOIDC || user.Role != "operator" || !user.Enabled {
		t.Fatalf("user = %+v, created = %v, err = %v", user, created, err)
	}
	if security.VerifyPassword(user.PasswordHash, "") || security.VerifyPassword(user.PasswordHash, OIDCPasswordHash) {
		t.Fatal("single sign-on account accepts a password")
	}
	if version, err := storage.Metadata(ctx, "minimum_security_version"); err != nil || version != "11" {
		t.Fatalf("security version = %q, %v", version, err)
	}
	if roles, _ := storage.UserRoleIDs(ctx, user.ID); !slices.Equal(roles, []string{"role_media"}) {
		t.Fatalf("roles = %v", roles)
	}
	if err := storage.SetUserRoles(ctx, user.ID, []string{"role_media", "role_manual"}); err != nil {
		t.Fatal(err)
	}

	// The next login follows the provider for the roles it granted, keeps the
	// name, and promotes. role_media is gone from the mapping, as when an
	// operator deletes its entry, so it is removed; role_manual was assigned
	// by hand and stays.
	identity.Username, identity.Role, identity.RoleIDs = "alice-renamed", "admin", []string{"role_backup"}
	user, created, err = storage.ProvisionOIDCUser(ctx, identity, "usr_unused", now.Add(time.Minute))
	if err != nil || created || user.ID != "usr_alice" || user.Username != "alice" || user.Role != "admin" {
		t.Fatalf("user = %+v, created = %v, err = %v", user, created, err)
	}
	roles, _ := storage.UserRoleIDs(ctx, user.ID)
	slices.Sort(roles)
	if !slices.Equal(roles, []string{"role_backup", "role_manual"}) {
		t.Fatalf("roles = %v", roles)
	}

	// A demotion that would leave no administrator is refused.
	if err := storage.UpdateUser(ctx, User{ID: "usr_admin", Username: "admin", Role: "operator", Enabled: true, UpdatedAt: now}, ""); err != nil {
		t.Fatal(err)
	}
	identity.Role = "operator"
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_unused", now); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("last admin demoted: %v", err)
	}

	user.Enabled, user.Role = false, "admin"
	if err := storage.UpdateUser(ctx, User{ID: "usr_admin", Username: "admin", Role: "admin", Enabled: true, UpdatedAt: now}, ""); err != nil {
		t.Fatal(err)
	}
	if err := storage.UpdateUser(ctx, user, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_unused", now); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled account signed in: %v", err)
	}
}

func TestProvisionOIDCUserLeavesRolesHeldByHand(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	now := time.Now().UTC()
	if err := storage.CreateRole(ctx, Role{ID: "role_media", Name: "media", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	identity := OIDCIdentity{Issuer: "https://id.example.com", Subject: "sub", Username: "dave", Role: "operator"}
	user, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_dave", now)
	if err != nil {
		t.Fatal(err)
	}
	// Given by hand first, then also granted by the provider.
	if err := storage.SetUserRoles(ctx, user.ID, []string{"role_media"}); err != nil {
		t.Fatal(err)
	}
	identity.RoleIDs = []string{"role_media"}
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "", now); err != nil {
		t.Fatal(err)
	}
	identity.RoleIDs = nil
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "", now); err != nil {
		t.Fatal(err)
	}
	if roles, _ := storage.UserRoleIDs(ctx, user.ID); !slices.Equal(roles, []string{"role_media"}) {
		t.Fatalf("hand-assigned role removed: %v", roles)
	}
}

func TestProvisionOIDCUserKeepsRoleReassignedByHand(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	now := time.Now().UTC()
	if err := storage.CreateRole(ctx, Role{ID: "role_media", Name: "media", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	identity := OIDCIdentity{Issuer: "https://id.example.com", Subject: "sub", Username: "erin", Role: "operator", RoleIDs: []string{"role_media"}}
	user, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_erin", now)
	if err != nil {
		t.Fatal(err)
	}
	// An administrator removes the provider's role and later gives it back.
	if err := storage.SetUserRoles(ctx, user.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := storage.SetUserRoles(ctx, user.ID, []string{"role_media"}); err != nil {
		t.Fatal(err)
	}
	identity.RoleIDs = nil
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "", now); err != nil {
		t.Fatal(err)
	}
	if roles, _ := storage.UserRoleIDs(ctx, user.ID); !slices.Equal(roles, []string{"role_media"}) {
		t.Fatalf("role reassigned by hand removed: %v", roles)
	}
}

func TestProvisionOIDCUserKeepsGrantWhenRolesAreSavedUnchanged(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	now := time.Now().UTC()
	for _, id := range []string{"role_media", "role_manual"} {
		if err := storage.CreateRole(ctx, Role{ID: id, Name: id, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	identity := OIDCIdentity{Issuer: "https://id.example.com", Subject: "sub", Username: "frank", Role: "operator", RoleIDs: []string{"role_media"}}
	user, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_frank", now)
	if err != nil {
		t.Fatal(err)
	}
	// Saving the roles again keeps role_media as the provider's.
	if err := storage.SetUserRoles(ctx, user.ID, []string{"role_media", "role_manual"}); err != nil {
		t.Fatal(err)
	}
	identity.RoleIDs = nil
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "", now); err != nil {
		t.Fatal(err)
	}
	if roles, _ := storage.UserRoleIDs(ctx, user.ID); !slices.Equal(roles, []string{"role_manual"}) {
		t.Fatalf("roles = %v", roles)
	}
}

func TestProvisionOIDCUserNeverLinksByName(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	if err := storage.EnsureAdmin(ctx, "usr_admin", "admin", "hash"); err != nil {
		t.Fatal(err)
	}
	_, _, err := storage.ProvisionOIDCUser(ctx, OIDCIdentity{Issuer: "https://id.example.com", Subject: "attacker", Username: "admin", Role: "admin"}, "usr_new", time.Now())
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("existing account taken over: %v", err)
	}
	if user, err := storage.UserByUsername(ctx, "admin"); err != nil || user.ID != "usr_admin" || user.AuthSource != AuthSourceLocal {
		t.Fatalf("admin = %+v, %v", user, err)
	}
	// The same subject at another issuer is another person.
	if _, _, err := storage.ProvisionOIDCUser(ctx, OIDCIdentity{Issuer: "https://a.example.com", Subject: "s", Username: "bob", Role: "operator"}, "usr_bob", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, created, err := storage.ProvisionOIDCUser(ctx, OIDCIdentity{Issuer: "https://b.example.com", Subject: "s", Username: "bob", Role: "operator"}, "usr_bob2", time.Now()); !errors.Is(err, ErrConflict) || created {
		t.Fatalf("subject from another issuer linked: %v", err)
	}
}

func TestOIDCLoginStateIsSingleUseAndExpires(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	now := time.Now().UTC()
	state := OIDCLoginState{Nonce: "n", CodeVerifier: "v", ReturnTo: "/nodes", ExpiresAt: now.Add(time.Minute)}
	if err := storage.CreateOIDCLoginState(ctx, "fresh", state); err != nil {
		t.Fatal(err)
	}
	got, err := storage.ConsumeOIDCLoginState(ctx, "fresh", now)
	if err != nil || got.Nonce != "n" || got.CodeVerifier != "v" || got.ReturnTo != "/nodes" {
		t.Fatalf("state = %+v, %v", got, err)
	}
	if _, err := storage.ConsumeOIDCLoginState(ctx, "fresh", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("state replayed: %v", err)
	}
	state.ExpiresAt = now.Add(-time.Second)
	if err := storage.CreateOIDCLoginState(ctx, "stale", state); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.ConsumeOIDCLoginState(ctx, "stale", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired state accepted: %v", err)
	}
	if err := storage.CreateOIDCLoginState(ctx, "old", state); err != nil {
		t.Fatal(err)
	}
	if purged, err := storage.PurgeExpiredOIDCLoginStates(ctx, now); err != nil || purged != 1 {
		t.Fatalf("purged = %d, %v", purged, err)
	}
}

func TestEmergencyRecoverAdminTurnsSingleSignOnAccountLocal(t *testing.T) {
	ctx := context.Background()
	storage := openOIDCTestStore(t)
	identity := OIDCIdentity{Issuer: "https://id.example.com", Subject: "sub", Username: "carol", Role: "admin"}
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_carol", time.Now()); err != nil {
		t.Fatal(err)
	}
	hash, err := security.HashPassword("a-recovery-password")
	if err != nil {
		t.Fatal(err)
	}
	result, err := storage.EmergencyRecoverAdmin(ctx, "", "carol", hash, "corr")
	if err != nil || result.User.AuthSource != AuthSourceLocal {
		t.Fatalf("result = %+v, %v", result, err)
	}
	user, _ := storage.UserByUsername(ctx, "carol")
	if user.AuthSource != AuthSourceLocal || !security.VerifyPassword(user.PasswordHash, "a-recovery-password") {
		t.Fatalf("recovered user = %+v", user)
	}
	if _, _, err := storage.ProvisionOIDCUser(ctx, identity, "usr_other", time.Now()); !errors.Is(err, ErrConflict) {
		t.Fatalf("recovered account still linked: %v", err)
	}
}
