package store

import "context"

type FolderShortcut struct {
	NodeID    string `json:"node_id"`
	MountID   string `json:"mount_id"`
	Path      string `json:"path"`
	Label     string `json:"label,omitempty"`
	VisitedAt string `json:"visited_at,omitempty"`
}

func (s *Store) FolderShortcuts(ctx context.Context, userID string) ([]FolderShortcut, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT node_id,mount_id,path,label,COALESCE(visited_at,'')
		FROM folder_shortcuts WHERE user_id=?
		ORDER BY (label=''), visited_at DESC, label, node_id, mount_id, path`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]FolderShortcut, 0)
	for rows.Next() {
		var item FolderShortcut
		if err := rows.Scan(&item.NodeID, &item.MountID, &item.Path, &item.Label, &item.VisitedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// A visit leaves a pinned label untouched. An unpin leaves the last visit intact.
func (s *Store) PutFolderShortcut(ctx context.Context, userID string, item FolderShortcut, visit bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if visit {
		_, err = tx.ExecContext(ctx, `INSERT INTO folder_shortcuts(user_id,node_id,mount_id,path,visited_at)
			VALUES(?,?,?,?,?) ON CONFLICT(user_id,node_id,mount_id,path) DO UPDATE SET visited_at=excluded.visited_at`,
			userID, item.NodeID, item.MountID, item.Path, item.VisitedAt)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO folder_shortcuts(user_id,node_id,mount_id,path,label)
			VALUES(?,?,?,?,?) ON CONFLICT(user_id,node_id,mount_id,path) DO UPDATE SET label=excluded.label`,
			userID, item.NodeID, item.MountID, item.Path, item.Label)
	}
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM folder_shortcuts WHERE rowid IN (
		SELECT rowid FROM folder_shortcuts WHERE user_id=? AND label='' ORDER BY visited_at DESC,rowid DESC LIMIT -1 OFFSET 24)`, userID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UnpinFolderShortcut(ctx context.Context, userID string, item FolderShortcut) error {
	_, err := s.db.ExecContext(ctx, `UPDATE folder_shortcuts SET label='' WHERE user_id=? AND node_id=? AND mount_id=? AND path=?`,
		userID, item.NodeID, item.MountID, item.Path)
	return err
}
