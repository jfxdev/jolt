package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"
)

// OIDCPasswordHash marks an account that signs in through the identity
// provider. It is not an Argon2id hash, so no password ever verifies against
// it.
const OIDCPasswordHash = "!oidc"

const (
	AuthSourceLocal = "local"
	AuthSourceOIDC  = "oidc"
)

var ErrUserDisabled = errors.New("user is disabled")

// OIDCLoginState is what the Control Tower remembers between sending a browser
// to the identity provider and receiving it back.
type OIDCLoginState struct {
	Nonce        string
	CodeVerifier string
	ReturnTo     string
	ExpiresAt    time.Time
}

func (s *Store) CreateOIDCLoginState(ctx context.Context, hash string, state OIDCLoginState) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO oidc_login_states(state_hash,nonce,code_verifier,return_to,expires_at) VALUES(?,?,?,?,?)`,
		hash, state.Nonce, state.CodeVerifier, state.ReturnTo, state.ExpiresAt.UTC().Format(time.RFC3339Nano))
	return err
}

// ConsumeOIDCLoginState returns the state once and deletes it, so a callback
// cannot be replayed.
func (s *Store) ConsumeOIDCLoginState(ctx context.Context, hash string, now time.Time) (OIDCLoginState, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OIDCLoginState{}, err
	}
	defer tx.Rollback()
	var state OIDCLoginState
	var expiresAt string
	err = tx.QueryRowContext(ctx, `SELECT nonce,code_verifier,return_to,expires_at FROM oidc_login_states WHERE state_hash=?`, hash).
		Scan(&state.Nonce, &state.CodeVerifier, &state.ReturnTo, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OIDCLoginState{}, ErrNotFound
	}
	if err != nil {
		return OIDCLoginState{}, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_login_states WHERE state_hash=?`, hash); err != nil {
		return OIDCLoginState{}, err
	}
	if err := tx.Commit(); err != nil {
		return OIDCLoginState{}, err
	}
	state.ExpiresAt, err = time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil || !state.ExpiresAt.After(now) {
		return OIDCLoginState{}, ErrNotFound
	}
	return state, nil
}

func (s *Store) PurgeExpiredOIDCLoginStates(ctx context.Context, now time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM oidc_login_states WHERE expires_at < ?`, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// OIDCIdentity is a verified person from the identity provider and the access
// their groups grant.
type OIDCIdentity struct {
	Issuer   string
	Subject  string
	Username string
	Role     string
	// RoleIDs are the custom roles the person's groups grant now.
	RoleIDs []string
}

// ProvisionOIDCUser finds the account linked to the issuer and subject, or
// creates one, and brings its role and provider-granted custom roles in line
// with the identity. A custom role counts as provider-granted only when a
// login added it; those the identity no longer grants are removed, even after
// their mapping is deleted, while roles assigned by hand are left alone. An account is linked only by issuer and subject, never by
// name: a username already taken returns ErrConflict.
func (s *Store) ProvisionOIDCUser(ctx context.Context, identity OIDCIdentity, newID string, now time.Time) (User, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, false, err
	}
	defer tx.Rollback()
	stamp := now.UTC().Format(time.RFC3339Nano)
	created := false
	var userID string
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM user_identities WHERE issuer=? AND subject=?`, identity.Issuer, identity.Subject).Scan(&userID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		userID, created = newID, true
		_, err = tx.ExecContext(ctx, `INSERT INTO users(id,username,password_hash,role,enabled,created_at,updated_at,auth_source) VALUES(?,?,?,?,1,?,?,?)`,
			userID, identity.Username, OIDCPasswordHash, identity.Role, stamp, stamp, AuthSourceOIDC)
		if isUniqueConstraint(err) {
			return User{}, false, ErrConflict
		}
		if err != nil {
			return User{}, false, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_identities(issuer,subject,user_id,created_at,last_login_at) VALUES(?,?,?,?,?)`,
			identity.Issuer, identity.Subject, userID, stamp, stamp); err != nil {
			return User{}, false, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO metadata(key,value) VALUES('minimum_security_version','11') ON CONFLICT(key) DO UPDATE SET value=CASE WHEN CAST(value AS INTEGER)<11 THEN '11' ELSE value END`); err != nil {
			return User{}, false, err
		}
	case err != nil:
		return User{}, false, err
	default:
		current, err := scanUser(tx.QueryRowContext(ctx, userSelect+` WHERE id=?`, userID))
		if err != nil {
			return User{}, false, err
		}
		if !current.Enabled {
			return User{}, false, ErrUserDisabled
		}
		if current.Role == "admin" && identity.Role != "admin" {
			var others int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1 AND id<>?`, userID).Scan(&others); err != nil {
				return User{}, false, err
			}
			if others == 0 {
				return User{}, false, ErrLastAdmin
			}
		}
		if current.Role != identity.Role {
			if _, err := tx.ExecContext(ctx, `UPDATE users SET role=?,updated_at=? WHERE id=?`, identity.Role, stamp, userID); err != nil {
				return User{}, false, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_identities SET last_login_at=? WHERE issuer=? AND subject=?`, stamp, identity.Issuer, identity.Subject); err != nil {
			return User{}, false, err
		}
	}
	granted, err := oidcRoleGrants(ctx, tx, userID)
	if err != nil {
		return User{}, false, err
	}
	for _, roleID := range granted {
		if slices.Contains(identity.RoleIDs, roleID) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id=? AND role_id=?`, userID, roleID); err != nil {
			return User{}, false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_role_grants WHERE user_id=? AND role_id=?`, userID, roleID); err != nil {
			return User{}, false, err
		}
	}
	for _, roleID := range identity.RoleIDs {
		// A mapped role that no longer exists is skipped rather than failing
		// every login.
		result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_roles(user_id,role_id,created_at) SELECT ?,id,? FROM roles WHERE id=?`, userID, stamp, roleID)
		if err != nil {
			return User{}, false, err
		}
		// A role the person already held by hand stays theirs by hand.
		if added, _ := result.RowsAffected(); added == 1 {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO oidc_role_grants(user_id,role_id,created_at) VALUES(?,?,?)`, userID, roleID, stamp); err != nil {
				return User{}, false, err
			}
		}
	}
	user, err := scanUser(tx.QueryRowContext(ctx, userSelect+` WHERE id=?`, userID))
	if err != nil {
		return User{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, false, err
	}
	return user, created, nil
}

func oidcRoleGrants(ctx context.Context, tx *sql.Tx, userID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT role_id FROM oidc_role_grants WHERE user_id=? ORDER BY role_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var roleIDs []string
	for rows.Next() {
		var roleID string
		if err := rows.Scan(&roleID); err != nil {
			return nil, err
		}
		roleIDs = append(roleIDs, roleID)
	}
	return roleIDs, rows.Err()
}
