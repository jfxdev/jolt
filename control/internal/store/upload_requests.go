package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

var ErrUploadRequestQuota = errors.New("upload request quota exceeded")

type UploadRequest struct {
	ID        string `json:"id"`
	TokenHash string `json:"-"`
	OwnerID   string `json:"-"`
	NodeID    string `json:"node_id"`
	MountID   string `json:"mount_id"`
	Path      string `json:"path"`
	Label     string `json:"label"`
	Review    bool   `json:"review"`
	MaxBytes  int64  `json:"max_bytes"`
	MaxFiles  int    `json:"max_files"`
	ExpiresAt int64  `json:"expires_at"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
}

type UploadRequestBatch struct {
	ID        string              `json:"id"`
	RequestID string              `json:"-"`
	KeyHash   string              `json:"-"`
	State     string              `json:"state"`
	CreatedAt int64               `json:"created_at"`
	Files     []UploadRequestFile `json:"files"`
}

type UploadRequestFile struct {
	ID       string `json:"id"`
	BatchID  string `json:"-"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	State    string `json:"state"`
	Checksum string `json:"checksum,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Cleaned  bool   `json:"-"`
}

const uploadRequestFields = "id,token_hash,owner_id,node_id,mount_id,path,label,review,max_bytes,max_files,expires_at,revoked_at"
const uploadBatchFields = "id,request_id,key_hash,state,created_at"
const uploadFileFields = "id,batch_id,name,size,state,checksum,reason,cleaned"

func (s *Store) migrateUploadCleanup() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`ALTER TABLE upload_request_files ADD COLUMN cleanup_after INTEGER NOT NULL DEFAULT 0`)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return nil
		}
		return err
	}
	// Older Control Towers recorded publication only after the node replied.
	// Treat their sealed files as potentially published until reconciled.
	_, err = tx.Exec(`UPDATE upload_request_files SET state='publishing',cleaned=0
		WHERE state='sealed' AND batch_id IN (SELECT id FROM upload_request_batches WHERE state='publishing')`)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE upload_request_files SET state='rejected',reason='link_inactive'
		WHERE cleaned=1 AND state IN ('reserved','sealed')
		AND batch_id IN (SELECT id FROM upload_request_batches WHERE state IN ('uploading','pending_review','publishing'))`)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func scanUploadRequest(row interface{ Scan(...any) error }) (UploadRequest, error) {
	var item UploadRequest
	err := row.Scan(&item.ID, &item.TokenHash, &item.OwnerID, &item.NodeID, &item.MountID, &item.Path, &item.Label, &item.Review, &item.MaxBytes, &item.MaxFiles, &item.ExpiresAt, &item.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return item, err
}
func scanUploadBatch(row interface{ Scan(...any) error }) (UploadRequestBatch, error) {
	var item UploadRequestBatch
	err := row.Scan(&item.ID, &item.RequestID, &item.KeyHash, &item.State, &item.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return item, err
}

func (s *Store) SaveUploadRequest(ctx context.Context, item UploadRequest) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO upload_requests(`+uploadRequestFields+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.TokenHash, item.OwnerID, item.NodeID, item.MountID, item.Path, item.Label, item.Review, item.MaxBytes, item.MaxFiles, item.ExpiresAt, item.RevokedAt)
	return err
}
func (s *Store) UploadRequest(ctx context.Context, id string) (UploadRequest, error) {
	return scanUploadRequest(s.db.QueryRowContext(ctx, `SELECT `+uploadRequestFields+` FROM upload_requests WHERE id=?`, id))
}
func (s *Store) UploadRequestByToken(ctx context.Context, digest string) (UploadRequest, error) {
	return scanUploadRequest(s.db.QueryRowContext(ctx, `SELECT `+uploadRequestFields+` FROM upload_requests WHERE token_hash=?`, digest))
}
func (s *Store) UploadRequests(ctx context.Context, owner string, now int64, offset, limit int) ([]UploadRequest, error) {
	query := `SELECT ` + uploadRequestFields + ` FROM upload_requests`
	var args []any
	if owner != "" {
		query += " WHERE owner_id=?"
		args = append(args, owner)
	}
	args = append(args, now, limit, offset)
	rows, err := s.db.QueryContext(ctx, query+" ORDER BY (revoked_at=0 AND expires_at>?) DESC,expires_at DESC,id DESC LIMIT ? OFFSET ?", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]UploadRequest, 0)
	for rows.Next() {
		item, err := scanUploadRequest(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (s *Store) RevokeUploadRequest(ctx context.Context, id string, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_requests SET revoked_at=? WHERE id=? AND revoked_at=0`, now, id)
	return err
}

func readUploadFiles(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, batchID string) ([]UploadRequestFile, error) {
	rows, err := db.QueryContext(ctx, `SELECT `+uploadFileFields+` FROM upload_request_files WHERE batch_id=? ORDER BY name,id`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]UploadRequestFile, 0)
	for rows.Next() {
		var file UploadRequestFile
		if err := rows.Scan(&file.ID, &file.BatchID, &file.Name, &file.Size, &file.State, &file.Checksum, &file.Reason, &file.Cleaned); err != nil {
			return nil, err
		}
		items = append(items, file)
	}
	return items, rows.Err()
}
func (s *Store) UploadBatch(ctx context.Context, id, requestID string) (UploadRequestBatch, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return UploadRequestBatch{}, err
	}
	defer tx.Rollback()
	item, err := scanUploadBatch(tx.QueryRowContext(ctx, `SELECT `+uploadBatchFields+` FROM upload_request_batches WHERE id=? AND request_id=?`, id, requestID))
	if err != nil {
		return item, err
	}
	item.Files, err = readUploadFiles(ctx, tx, id)
	return item, err
}
func (s *Store) UploadBatches(ctx context.Context, requestID string) ([]UploadRequestBatch, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+uploadBatchFields+` FROM upload_request_batches WHERE request_id=? ORDER BY created_at DESC,id DESC LIMIT 100`, requestID)
	if err != nil {
		return nil, err
	}
	items := make([]UploadRequestBatch, 0)
	for rows.Next() {
		item, err := scanUploadBatch(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for index := range items {
		items[index].Files, err = readUploadFiles(ctx, tx, items[index].ID)
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (s *Store) CreateUploadBatch(ctx context.Context, link UploadRequest, batch UploadRequestBatch) (UploadRequestBatch, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return batch, err
	}
	defer tx.Rollback()
	stored, err := scanUploadBatch(tx.QueryRowContext(ctx, `SELECT `+uploadBatchFields+` FROM upload_request_batches WHERE request_id=? AND key_hash=?`, link.ID, batch.KeyHash))
	if err == nil {
		stored.Files, err = readUploadFiles(ctx, tx, stored.ID)
		if err != nil {
			return batch, err
		}
		wanted := map[string]int64{}
		for _, file := range batch.Files {
			wanted[file.Name] = file.Size
		}
		if len(wanted) != len(stored.Files) {
			return batch, ErrConflict
		}
		for _, file := range stored.Files {
			if size, ok := wanted[file.Name]; !ok || size != file.Size {
				return batch, ErrConflict
			}
		}
		return stored, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return batch, err
	}
	var files int
	var bytes int64
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(SUM(f.size),0)
		FROM upload_request_files f JOIN upload_request_batches b ON f.batch_id=b.id WHERE b.request_id=?`, link.ID).Scan(&files, &bytes)
	if err != nil {
		return batch, err
	}
	for _, file := range batch.Files {
		if file.Size > link.MaxBytes-bytes {
			return batch, ErrUploadRequestQuota
		}
		bytes += file.Size
		files++
	}
	if files > link.MaxFiles {
		return batch, ErrUploadRequestQuota
	}
	inserted, err := tx.ExecContext(ctx, `INSERT INTO upload_request_batches(`+uploadBatchFields+`)
		SELECT ?,?,?,?,? FROM upload_requests WHERE id=? AND revoked_at=0`,
		batch.ID, link.ID, batch.KeyHash, batch.State, batch.CreatedAt, link.ID)
	if err != nil {
		return batch, err
	}
	count, err := inserted.RowsAffected()
	if err != nil {
		return batch, err
	}
	if count != 1 {
		return batch, ErrNotFound
	}
	for _, file := range batch.Files {
		_, err = tx.ExecContext(ctx, `INSERT INTO upload_request_files(id,batch_id,name,size,state) VALUES(?,?,?,?,?)`, file.ID, batch.ID, file.Name, file.Size, file.State)
		if err != nil {
			return batch, err
		}
	}
	return batch, tx.Commit()
}

func (s *Store) UpdateUploadBatch(ctx context.Context, id, state string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_request_batches SET state=? WHERE id=?`, state, id)
	return err
}
func (s *Store) UpdateUploadRequestFile(ctx context.Context, file UploadRequestFile) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_request_files SET state=?,checksum=?,reason=?,cleaned=? WHERE id=?`,
		file.State, file.Checksum, file.Reason, file.Cleaned, file.ID)
	return err
}

type UploadCleanupItem struct {
	RequestID, BatchID, NodeID, MountID string
	FileID                              string
}

func (s *Store) UploadCleanup(ctx context.Context, now int64) ([]UploadCleanupItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT r.id,b.id,r.node_id,r.mount_id,f.id
		FROM upload_request_files f JOIN upload_request_batches b ON f.batch_id=b.id JOIN upload_requests r ON b.request_id=r.id
		WHERE f.cleaned=0 AND f.cleanup_after<=? AND
		(f.state IN ('published','rejected') OR r.revoked_at>0 OR r.expires_at<=? OR b.state='rejected')
		ORDER BY f.cleanup_after,b.created_at,f.id LIMIT 100`, now, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]UploadCleanupItem, 0)
	for rows.Next() {
		var item UploadCleanupItem
		if err := rows.Scan(&item.RequestID, &item.BatchID, &item.NodeID, &item.MountID, &item.FileID); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (s *Store) RecordUploadCleanup(ctx context.Context, id string, retryAt int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_request_files SET cleaned=?,cleanup_after=? WHERE id=?`, retryAt == 0, retryAt, id)
	return err
}

func (s *Store) FinalizeExpiredUploadBatches(ctx context.Context, now int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE upload_request_batches AS batch SET state=CASE
		WHEN EXISTS (SELECT 1 FROM upload_request_files f WHERE f.batch_id=batch.id AND f.state='unconfirmed') THEN 'publication_unconfirmed'
		WHEN NOT EXISTS (SELECT 1 FROM upload_request_files f WHERE f.batch_id=batch.id AND f.state='published') THEN 'rejected'
		WHEN EXISTS (SELECT 1 FROM upload_request_files f WHERE f.batch_id=batch.id AND f.state='rejected') THEN 'partially_published'
		ELSE 'published' END
		WHERE batch.state IN ('uploading','pending_review','publishing','publication_unconfirmed')
		AND EXISTS (SELECT 1 FROM upload_requests r WHERE r.id=batch.request_id AND (r.revoked_at>0 OR r.expires_at<=?))
		AND NOT EXISTS (SELECT 1 FROM upload_request_files f WHERE f.batch_id=batch.id AND f.state NOT IN ('published','rejected','unconfirmed'))`, now)
	return err
}

func (s *Store) UploadRequestReservedBytes(ctx context.Context) (int64, error) {
	var bytes int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size),0) FROM upload_request_files
		WHERE cleaned=0 AND state<>'published'`).Scan(&bytes)
	return bytes, err
}
