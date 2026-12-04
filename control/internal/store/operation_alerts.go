package store

import (
	"context"
	"database/sql"
	"errors"
)

type OperationAlert struct {
	ID         string `json:"id"`
	Event      string `json:"event"`
	NodeID     string `json:"node_id,omitempty"`
	JobID      string `json:"job_id,omitempty"`
	ResourceID string `json:"-"`
	CreatedAt  int64  `json:"created_at"`
	Read       bool   `json:"read"`
	Delivery   string `json:"delivery,omitempty"`
	Attempts   int    `json:"-"`
}

type JobObservation struct {
	NodeID, JobID, State string
	Bytes                int64
	Files, Attempt       int
	ProgressAt, SeenAt   int64
}

const operationAlertFields = "id,event,node_id,job_id,resource_id,created_at,delivery_state,attempts"

func (s *Store) SaveOperationAlert(ctx context.Context, alert OperationAlert, deliver bool) error {
	state := "disabled"
	if deliver {
		state = "pending"
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO operation_alerts(id,event,node_id,job_id,resource_id,created_at,delivery_state,next_attempt_at)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, alert.ID, alert.Event, alert.NodeID, alert.JobID, alert.ResourceID, alert.CreatedAt, state, alert.CreatedAt)
	return err
}

func scanOperationAlert(row interface{ Scan(...any) error }) (OperationAlert, error) {
	var alert OperationAlert
	err := row.Scan(&alert.ID, &alert.Event, &alert.NodeID, &alert.JobID, &alert.ResourceID, &alert.CreatedAt, &alert.Delivery, &alert.Attempts, &alert.Read)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return alert, err
}

func readOperationAlerts(rows *sql.Rows) ([]OperationAlert, error) {
	defer rows.Close()
	alerts := make([]OperationAlert, 0)
	for rows.Next() {
		alert, err := scanOperationAlert(rows)
		if err != nil {
			return nil, err
		}
		alerts = append(alerts, alert)
	}
	return alerts, rows.Err()
}

func (s *Store) OperationAlerts(ctx context.Context, userID string, now int64, before OperationAlert, limit int) ([]OperationAlert, error) {
	query := `SELECT ` + operationAlertFields + `,
		EXISTS(SELECT 1 FROM operation_alert_reads WHERE alert_id=operation_alerts.id AND user_id=?)
		FROM operation_alerts WHERE created_at>=?`
	args := []any{userID, now - 30*24*60*60}
	if before.ID != "" {
		query += ` AND (created_at,id)<(?,?)`
		args = append(args, before.CreatedAt, before.ID)
	}
	rows, err := s.db.QueryContext(ctx, query+` ORDER BY created_at DESC,id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	return readOperationAlerts(rows)
}
func (s *Store) OperationAlert(ctx context.Context, id, userID string) (OperationAlert, error) {
	return scanOperationAlert(s.db.QueryRowContext(ctx, `SELECT `+operationAlertFields+`,
		EXISTS(SELECT 1 FROM operation_alert_reads WHERE alert_id=operation_alerts.id AND user_id=?)
		FROM operation_alerts WHERE id=?`, userID, id))
}
func (s *Store) ReadOperationAlert(ctx context.Context, id, userID string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO operation_alert_reads(user_id,alert_id) VALUES(?,?) ON CONFLICT DO NOTHING`, userID, id)
	return err
}
func (s *Store) PendingOperationWebhooks(ctx context.Context, now int64) ([]OperationAlert, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+operationAlertFields+`,0 FROM operation_alerts
		WHERE delivery_state='pending' AND next_attempt_at<=? ORDER BY next_attempt_at,id LIMIT 30`, now)
	if err != nil {
		return nil, err
	}
	return readOperationAlerts(rows)
}
func (s *Store) UpdateOperationWebhook(ctx context.Context, alert OperationAlert, next int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE operation_alerts SET attempts=?,delivery_state=?,next_attempt_at=? WHERE id=?`,
		alert.Attempts, alert.Delivery, next, alert.ID)
	return err
}
func (s *Store) PruneOperationAlerts(ctx context.Context, now int64) error {
	cutoff := now - 30*24*60*60
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM operation_alerts WHERE created_at<?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM job_observations WHERE seen_at<?`, cutoff); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) JobObservation(ctx context.Context, nodeID, jobID string) (JobObservation, error) {
	var item JobObservation
	item.NodeID, item.JobID = nodeID, jobID
	err := s.db.QueryRowContext(ctx, `SELECT state,bytes,files,attempt,progress_at,seen_at FROM job_observations WHERE node_id=? AND job_id=?`, nodeID, jobID).
		Scan(&item.State, &item.Bytes, &item.Files, &item.Attempt, &item.ProgressAt, &item.SeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return item, err
}
func (s *Store) SaveJobObservation(ctx context.Context, item JobObservation) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO job_observations(node_id,job_id,state,bytes,files,attempt,progress_at,seen_at)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(node_id,job_id) DO UPDATE SET
		state=excluded.state,bytes=excluded.bytes,files=excluded.files,attempt=excluded.attempt,progress_at=excluded.progress_at,seen_at=excluded.seen_at`,
		item.NodeID, item.JobID, item.State, item.Bytes, item.Files, item.Attempt, item.ProgressAt, item.SeenAt)
	return err
}
