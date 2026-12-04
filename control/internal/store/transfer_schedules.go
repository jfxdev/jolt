package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type TransferWindow struct {
	Day   int    `json:"day"`
	Start string `json:"start"`
	End   string `json:"end"`
}

type TransferSchedule struct {
	ID                string           `json:"id"`
	Label             string           `json:"label"`
	AccountID         string           `json:"account_id"`
	CredentialID      string           `json:"credential_id"`
	DestinationNodeID string           `json:"destination_node_id"`
	Request           json.RawMessage  `json:"-"`
	Cron              string           `json:"cron"`
	Timezone          string           `json:"timezone"`
	Windows           []TransferWindow `json:"windows"`
	Enabled           bool             `json:"enabled"`
	NextAt            int64            `json:"-"`
}

type TransferScheduleRun struct {
	ID          string `json:"id"`
	ScheduleID  string `json:"schedule_id"`
	ScheduledAt int64  `json:"scheduled_at"`
	State       string `json:"state"`
	JobID       string `json:"job_id,omitempty"`
	PendingID   string `json:"pending_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
	UpdatedAt   int64  `json:"updated_at"`
}

const scheduleFields = "id,label,account_id,credential_id,destination_node_id,request_json,cron,timezone,windows_json,enabled,next_at"
const runFields = "id,schedule_id,scheduled_at,state,job_id,pending_id,reason,updated_at"

func scanSchedule(row interface{ Scan(...any) error }) (TransferSchedule, error) {
	var item TransferSchedule
	var request, windows string
	err := row.Scan(&item.ID, &item.Label, &item.AccountID, &item.CredentialID, &item.DestinationNodeID, &request, &item.Cron, &item.Timezone, &windows, &item.Enabled, &item.NextAt)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrNotFound
	}
	if err == nil {
		item.Request = json.RawMessage(request)
		err = json.Unmarshal([]byte(windows), &item.Windows)
	}
	return item, err
}

func scanScheduleRun(row interface{ Scan(...any) error }) (TransferScheduleRun, error) {
	var run TransferScheduleRun
	err := row.Scan(&run.ID, &run.ScheduleID, &run.ScheduledAt, &run.State, &run.JobID, &run.PendingID, &run.Reason, &run.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return run, err
}

func (s *Store) CreateSchedule(ctx context.Context, item TransferSchedule) error {
	windows, err := json.Marshal(item.Windows)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO transfer_schedules(`+scheduleFields+`) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.Label, item.AccountID, item.CredentialID, item.DestinationNodeID, string(item.Request), item.Cron, item.Timezone, string(windows), item.Enabled, item.NextAt)
	return err
}

func (s *Store) Schedule(ctx context.Context, id string) (TransferSchedule, error) {
	return scanSchedule(s.db.QueryRowContext(ctx, `SELECT `+scheduleFields+` FROM transfer_schedules WHERE id=?`, id))
}

func (s *Store) Schedules(ctx context.Context, dueAt *time.Time) ([]TransferSchedule, error) {
	query := `SELECT ` + scheduleFields + ` FROM transfer_schedules ORDER BY label,id`
	var args []any
	if dueAt != nil {
		query = `SELECT ` + scheduleFields + ` FROM transfer_schedules WHERE enabled=1 AND next_at<=? ORDER BY next_at,id LIMIT 100`
		args = append(args, dueAt.Unix())
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]TransferSchedule, 0)
	for rows.Next() {
		item, err := scanSchedule(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) SetScheduleEnabled(ctx context.Context, id string, enabled bool, next time.Time) error {
	result, err := s.db.ExecContext(ctx, `UPDATE transfer_schedules SET enabled=?,next_at=? WHERE id=?`, enabled, next.Unix(), id)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err == nil && rows == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) ClaimScheduleSlot(ctx context.Context, schedule TransferSchedule, run TransferScheduleRun, next time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE transfer_schedules SET next_at=? WHERE id=? AND enabled=1 AND next_at=?`, next.Unix(), schedule.ID, schedule.NextAt)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	if run.State == "dispatching" {
		var active bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM transfer_schedule_runs WHERE schedule_id=? AND state IN ('dispatching','pending_approval','submitted'))`, schedule.ID).Scan(&active)
		if err != nil {
			return err
		}
		if active {
			run.State, run.Reason = "skipped", "previous_run_active"
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO transfer_schedule_runs(`+runFields+`) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(schedule_id,scheduled_at) DO NOTHING`,
		run.ID, run.ScheduleID, run.ScheduledAt, run.State, run.JobID, run.PendingID, run.Reason, run.UpdatedAt)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ScheduleRun(ctx context.Context, id string) (TransferScheduleRun, error) {
	return scanScheduleRun(s.db.QueryRowContext(ctx, `SELECT `+runFields+` FROM transfer_schedule_runs WHERE id=?`, id))
}

func (s *Store) ActiveScheduleRun(ctx context.Context, id string) (TransferScheduleRun, error) {
	return scanScheduleRun(s.db.QueryRowContext(ctx, `SELECT `+runFields+` FROM transfer_schedule_runs
		WHERE schedule_id=? AND state IN ('dispatching','pending_approval','submitted')
		ORDER BY scheduled_at DESC LIMIT 1`, id))
}

func (s *Store) ScheduleRuns(ctx context.Context, scheduleID string) ([]TransferScheduleRun, error) {
	query := `SELECT ` + runFields + ` FROM transfer_schedule_runs WHERE schedule_id=? ORDER BY scheduled_at DESC LIMIT 100`
	args := []any{scheduleID}
	if scheduleID == "" {
		query = `SELECT ` + runFields + ` FROM transfer_schedule_runs WHERE state IN ('dispatching','pending_approval','submitted') ORDER BY updated_at,id LIMIT 100`
		args = nil
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]TransferScheduleRun, 0)
	for rows.Next() {
		run, err := scanScheduleRun(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, run)
	}
	return result, rows.Err()
}

func (s *Store) SaveScheduleRun(ctx context.Context, run TransferScheduleRun) error {
	_, err := s.db.ExecContext(ctx, `UPDATE transfer_schedule_runs SET state=?,job_id=?,pending_id=?,reason=?,updated_at=? WHERE id=?`,
		run.State, run.JobID, run.PendingID, run.Reason, run.UpdatedAt, run.ID)
	return err
}

func (s *Store) ScheduleCredentialHash(ctx context.Context, accountID, id string) (string, error) {
	var digest string
	err := s.db.QueryRowContext(ctx, `SELECT token_hash FROM service_account_tokens WHERE id=? AND service_account_id=?`, id, accountID).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return digest, err
}

func (s *Store) ScheduledPendingOperation(ctx context.Context, runID string) (PendingOperation, error) {
	op, err := scanPending(s.db.QueryRowContext(ctx, `SELECT `+pendingColumns+` FROM pending_operations WHERE kind=? AND raw_query=? ORDER BY created_at LIMIT 1`,
		PendingKindTransfer, "schedule_run="+runID))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return op, err
}
