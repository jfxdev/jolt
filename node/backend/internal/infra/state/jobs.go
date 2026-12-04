package state

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jfxdev/jolt/backend/internal/entities"
	"github.com/jfxdev/jolt/backend/internal/signedauth"
)

type idempotencyRecord struct {
	JobID       string `yaml:"job_id"`
	RequestHash string `yaml:"request_hash"`
}

func order(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }
func (s *Store) CreateJob(ctx context.Context, j entities.Job, key string) (entities.Job, bool, error) {
	return s.CreateJobWithItemsHashed(ctx, j, nil, key, "")
}
func (s *Store) CreateJobWithItems(ctx context.Context, j entities.Job, items []entities.JobItem, key string) (entities.Job, bool, error) {
	return s.CreateJobWithItemsHashed(ctx, j, items, key, "")
}
func (s *Store) CreateJobWithItemsHashed(ctx context.Context, j entities.Job, items []entities.JobItem, key, hash string) (entities.Job, bool, error) {
	if j.DestructivePlanID != "" || j.SignedAuthBound || j.RequiresSignedAuth || j.SignedAuthActorID != "" || j.SignedAuthCredentialID != "" {
		return entities.Job{}, false, ErrInUse
	}
	reused := false
	err := s.update(ctx, func(tx *transaction) error {
		if key != "" {
			v, err := get[idempotencyRecord](s, "idempotency", key)
			if err == nil {
				if hash != "" && hash != v.RequestHash {
					return ErrIdempotencyConflict
				}
				j, err = get[entities.Job](s, "jobs", v.JobID)
				if err == nil && (j.RequiresSignedAuth || j.SignedAuthBound || j.DestructivePlanID != "") {
					return ErrIdempotencyConflict
				}
				reused = err == nil
				return err
			} else if !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		if _, ok := s.index["jobs"][j.ID]; ok {
			return errors.New("job already exists")
		}
		if err := tx.put("jobs", j.ID, j.PeerNodeID, order(j.CreatedAt), j); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, item := range items {
			item.JobID = j.ID
			k := itemKey(item)
			if seen[k] {
				return errors.New("duplicate job item")
			}
			seen[k] = true
			if err := tx.put("items", k, j.ID, fmt.Sprintf("%012d", item.Ordinal), item); err != nil {
				return err
			}
		}
		if key != "" {
			return tx.put("idempotency", key, "", "", idempotencyRecord{j.ID, hash})
		}
		return nil
	})
	return j, reused, err
}

// CreateJobAwaitingAuthorization persists an actor-bound local job in a
// non-runnable state. This is internal groundwork; the caller must validate
// request permissions and supply a collision-resistant request hash.
func (s *Store) CreateJobAwaitingAuthorization(ctx context.Context, j entities.Job, actorID, credentialID, key, hash string) (entities.Job, bool, error) {
	if j.Type != "delete" && j.Type != "copy_local" && j.Type != "move_local" {
		return entities.Job{}, false, ErrInUse
	}
	return s.createJobAwaitingAuthorization(ctx, j, nil, actorID, credentialID, key, hash, nil)
}

// CreatePlannedJobAwaitingAuthorization does the same for a node-to-node copy,
// persisting its plan items in the same transaction so the job can never run
// without them.
func (s *Store) CreatePlannedJobAwaitingAuthorization(ctx context.Context, j entities.Job, items []entities.JobItem, actorID, credentialID, key, hash string) (entities.Job, bool, error) {
	if j.Type != "transfer_pull_batch" || len(items) == 0 {
		return entities.Job{}, false, ErrInUse
	}
	return s.createJobAwaitingAuthorization(ctx, j, items, actorID, credentialID, key, hash, nil)
}

// MovePlanBinding is the confirmation a node-to-node move consumes; see entities.
type MovePlanBinding = entities.MovePlanBinding

// CreatePlannedMoveAwaitingAuthorization persists a node-to-node move together
// with its plan items and consumes its one-use confirmation, in one transaction.
// The plan must belong to the lease's actor, carry the token and the same digest
// of planned entries, and not have expired; a repeated request returns the job.
func (s *Store) CreatePlannedMoveAwaitingAuthorization(ctx context.Context, j entities.Job, items []entities.JobItem, actorID, credentialID, key, hash string, plan MovePlanBinding) (entities.Job, bool, error) {
	if j.Type != "transfer_move_batch" || len(items) == 0 || !signedauth.ValidKeyID(plan.PlanID) || !planDigest(plan.TokenHash) || !planDigest(plan.Digest) || plan.Now.IsZero() {
		return entities.Job{}, false, ErrInUse
	}
	return s.createJobAwaitingAuthorization(ctx, j, items, actorID, credentialID, key, hash, &plan)
}

func (s *Store) createJobAwaitingAuthorization(ctx context.Context, j entities.Job, items []entities.JobItem, actorID, credentialID, key, hash string, plan *MovePlanBinding) (entities.Job, bool, error) {
	if !signedauth.ValidKeyID(j.ID) || !signedauth.ValidKeyID(j.MountID) || !signedauth.ValidKeyID(actorID) || !signedauth.ValidKeyID(credentialID) || key == "" || hash == "" || j.State != "queued" || j.DestructivePlanID != "" || j.SignedAuthBound || j.RequiresSignedAuth || j.SignedAuthActorID != "" || j.SignedAuthCredentialID != "" {
		return entities.Job{}, false, ErrInUse
	}
	reused := false
	err := s.update(ctx, func(tx *transaction) error {
		previous, err := get[idempotencyRecord](s, "idempotency", key)
		if err == nil {
			if previous.RequestHash != hash {
				return ErrIdempotencyConflict
			}
			stored, err := get[entities.Job](s, "jobs", previous.JobID)
			if err != nil {
				return err
			}
			if !stored.RequiresSignedAuth || stored.SignedAuthActorID != actorID || stored.SignedAuthCredentialID != credentialID || plan != nil && stored.DestructivePlanID != plan.PlanID {
				return ErrIdempotencyConflict
			}
			j, reused = stored, true
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		if _, exists := s.index["jobs"][j.ID]; exists {
			return ErrInUse
		}
		if err := s.ensureSecurityVersion(6); err != nil {
			return err
		}
		if plan != nil {
			if err := consumeMovePlan(tx, s, plan, actorID, &j, key, hash); err != nil {
				return err
			}
		}
		j.RequiresSignedAuth, j.SignedAuthActorID, j.SignedAuthCredentialID = true, actorID, credentialID
		j.State, j.Phase, j.Error, j.NextAttemptAt = "waiting_validation", "waiting_authorization", "job execution requires authorization and validation", nil
		if err := tx.put("jobs", j.ID, j.PeerNodeID, order(j.CreatedAt), j); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, item := range items {
			item.JobID = j.ID
			k := itemKey(item)
			if seen[k] {
				return errors.New("duplicate job item")
			}
			seen[k] = true
			if err := tx.put("items", k, j.ID, fmt.Sprintf("%012d", item.Ordinal), item); err != nil {
				return err
			}
		}
		return tx.put("idempotency", key, "", "", idempotencyRecord{j.ID, hash})
	})
	if err != nil {
		return entities.Job{}, false, err
	}
	return j, reused, nil
}
func (s *Store) FindJobByIdempotency(ctx context.Context, key string) (j entities.Job, hash string, found bool, err error) {
	err = s.view(ctx, func() error {
		v, e := get[idempotencyRecord](s, "idempotency", key)
		if errors.Is(e, ErrNotFound) {
			return nil
		}
		if e != nil {
			return e
		}
		j, e = get[entities.Job](s, "jobs", v.JobID)
		hash = v.RequestHash
		found = e == nil
		return e
	})
	return
}
func (s *Store) UpdateJob(ctx context.Context, j entities.Job) error {
	return s.update(ctx, func(tx *transaction) error {
		old, e := get[entities.Job](s, "jobs", j.ID)
		if e != nil {
			return e
		}
		if !validSecuredJobUpdate(old, j) {
			return ErrInUse
		}
		j.CreatedAt = old.CreatedAt
		return tx.put("jobs", j.ID, j.PeerNodeID, order(j.CreatedAt), j)
	})
}
func (s *Store) UpdateJobWithEvent(ctx context.Context, j entities.Job, event entities.JobEvent) error {
	return s.update(ctx, func(tx *transaction) error {
		if event.JobID != j.ID {
			return errors.New("job event does not belong to job")
		}
		old, e := get[entities.Job](s, "jobs", j.ID)
		if e != nil {
			return e
		}
		if !validSecuredJobUpdate(old, j) {
			return ErrInUse
		}
		j.CreatedAt = old.CreatedAt
		if err := tx.put("jobs", j.ID, j.PeerNodeID, order(j.CreatedAt), j); err != nil {
			return err
		}
		event.ID = int64(s.sequence + 1)
		key := fmt.Sprintf("%020d", event.ID)
		return tx.put("events", key, event.JobID, key, event)
	})
}

// securedJobKind reports whether the job is one the node knows how to run
// under a signed authorization: a local copy, or a delete or move that carries
// a confirmed destructive plan. A delete or move without a plan never runs.
func securedJobKind(job entities.Job) bool {
	switch job.Type {
	case "copy_local", "transfer_pull_batch":
		return job.DestructivePlanID == ""
	case "delete", "move_local", "transfer_move_batch":
		return job.DestructivePlanID != ""
	}
	return false
}

// executableSecuredJob reports whether a secured job may run: one of those
// kinds, bound to a renewable signed authorization.
func executableSecuredJob(job entities.Job) bool {
	return job.SignedAuthBound && securedJobKind(job)
}

// validSecuredJobUpdate keeps secured jobs from being started by a generic
// update. Only ClaimNextSecuredJob moves a job to running, after verifying its
// lease; once running, the claimed executor may take it to any state.
func validSecuredJobUpdate(old, next entities.Job) bool {
	if old.DestructivePlanID != next.DestructivePlanID || old.SignedAuthBound != next.SignedAuthBound || old.RequiresSignedAuth != next.RequiresSignedAuth || old.SignedAuthActorID != next.SignedAuthActorID || old.SignedAuthCredentialID != next.SignedAuthCredentialID {
		return false
	}
	if old.DestructivePlanID == "" && !old.SignedAuthBound && !old.RequiresSignedAuth {
		return true
	}
	if old.Type != next.Type || old.MountID != next.MountID || old.SourcePath != next.SourcePath || old.Destination != next.Destination || old.Overwrite != next.Overwrite || old.Recursive != next.Recursive || old.ConflictPolicy != next.ConflictPolicy || old.SourceChangePolicy != next.SourceChangePolicy || old.VerifyChecksum != next.VerifyChecksum || old.BandwidthLimit != next.BandwidthLimit || old.MaxParallelFiles != next.MaxParallelFiles || old.MaxParallelChunks != next.MaxParallelChunks || old.MaxAttempts != next.MaxAttempts || old.PeerNodeID != next.PeerNodeID || old.SourceGrantID != next.SourceGrantID || old.DestinationGrantID != next.DestinationGrantID {
		return false
	}
	if old.State == "canceled" && next.State != "canceled" {
		return false
	}
	if executableSecuredJob(old) {
		switch old.State {
		case "running", "pause_requested", "cancel_requested":
			return true
		case "completed", "completed_with_warnings":
			return next.State == old.State
		}
		return next.State == "waiting_validation" || next.State == "paused" || next.State == "canceled" || next.State == "queued"
	}
	return next.State == "waiting_validation" || next.State == "paused" || next.State == "canceled"
}

// jobItemsWritable lets only the executor that claimed a secured local copy
// record its plan and progress; other secured jobs have no writable items.
func jobItemsWritable(job entities.Job) bool {
	if !job.RequiresSignedAuth && !job.SignedAuthBound && job.DestructivePlanID == "" {
		return true
	}
	if !executableSecuredJob(job) {
		return false
	}
	switch job.State {
	case "running", "pause_requested", "cancel_requested":
		return true
	}
	return false
}

// ClaimNextSecuredJob starts the oldest queued local copy whose persisted lease
// still verifies for this node. Queued jobs without a valid lease are returned
// to waiting_validation so that a later renewal resumes them.
func (s *Store) ClaimNextSecuredJob(ctx context.Context, nodeID string, keys map[string]ed25519.PublicKey, now time.Time) (job entities.Job, err error) {
	if !signedauth.ValidKeyID(nodeID) || now.IsZero() {
		return entities.Job{}, ErrInUse
	}
	err = s.update(ctx, func(tx *transaction) error {
		ids := append([]string(nil), s.ordered[indexSelection{"jobs", "state", "queued"}]...)
		for _, id := range ids {
			j, e := get[entities.Job](s, "jobs", id)
			if e != nil {
				return e
			}
			if j.State != "queued" || !executableSecuredJob(j) || (j.NextAttemptAt != nil && j.NextAttemptAt.After(now)) {
				continue
			}
			if _, _, e := s.verifiedJobLease(j, nodeID, keys, now); e != nil {
				j.State, j.Phase, j.UpdatedAt = "waiting_validation", "waiting_authorization", now
				j.Error = "job authorization expired; waiting for renewal"
				if e := tx.put("jobs", id, j.PeerNodeID, order(j.CreatedAt), j); e != nil {
					return e
				}
				continue
			}
			j.State, j.Phase, j.UpdatedAt, j.NextAttemptAt = "running", "validation", now, nil
			j.Attempt++
			if j.StartedAt == nil {
				j.StartedAt = &now
			}
			job = j
			return tx.put("jobs", id, j.PeerNodeID, order(j.CreatedAt), j)
		}
		// Keep the parked jobs: returning an error here would roll them back.
		return nil
	})
	if err == nil && job.ID == "" {
		err = ErrNotFound
	}
	return
}
func (s *Store) GetJob(ctx context.Context, id string) (v entities.Job, err error) {
	err = s.view(ctx, func() error { v, err = get[entities.Job](s, "jobs", id); return err })
	return
}
func (s *Store) ListJobs(ctx context.Context, limit int) (out []entities.Job, err error) {
	err = s.view(ctx, func() error {
		ids := keys(s, "jobs", "")
		for i := len(ids) - 1; i >= 0 && (limit < 0 || len(out) < limit); i-- {
			v, e := get[entities.Job](s, "jobs", ids[i])
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	return
}

func (s *Store) ListJobObservations(ctx context.Context, state, before string, recentFailure time.Time, limit int) (out []entities.Job, next string, err error) {
	err = s.view(ctx, func() error {
		ids := s.ordered[indexSelection{"jobs", "state", state}]
		end := len(ids)
		if before != "" {
			at, id, _ := strings.Cut(before, "|")
			end = s.indexPosition(ids, "jobs", id, at)
		}
		for i := end - 1; i >= 0; i-- {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := ids[i]
			if state == "failed" && s.index["jobs"][id].FailedAt.Before(recentFailure) {
				continue
			}
			if len(out) == limit {
				last := out[len(out)-1].ID
				next = s.index["jobs"][last].Order + "|" + last
				break
			}
			job, err := get[entities.Job](s, "jobs", id)
			if err != nil {
				return err
			}
			out = append(out, job)
		}
		return nil
	})
	return out, next, err
}
func (s *Store) ListJobsByPeer(ctx context.Context, peer string) (out []entities.Job, err error) {
	err = s.view(ctx, func() error {
		ids := keys(s, "jobs", peer)
		for i := len(ids) - 1; i >= 0; i-- {
			v, e := get[entities.Job](s, "jobs", ids[i])
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	return
}
func (s *Store) ClaimNextJob(ctx context.Context, now time.Time) (job entities.Job, err error) {
	err = s.update(ctx, func(tx *transaction) error {
		for _, id := range s.ordered[indexSelection{"jobs", "state", "queued"}] {
			j, e := get[entities.Job](s, "jobs", id)
			if e != nil {
				return e
			}
			if j.State != "queued" || j.DestructivePlanID != "" || j.SignedAuthBound || j.RequiresSignedAuth || (j.NextAttemptAt != nil && j.NextAttemptAt.After(now)) {
				continue
			}
			j.State, j.Phase, j.UpdatedAt, j.NextAttemptAt = "running", "validation", now, nil
			j.Attempt++
			if j.StartedAt == nil {
				j.StartedAt = &now
			}
			job = j
			return tx.put("jobs", id, j.PeerNodeID, order(j.CreatedAt), j)
		}
		return ErrNotFound
	})
	return
}
func (s *Store) changeJobs(ctx context.Context, now time.Time, states map[string]bool, match func(entities.Job) bool, recovery bool) (out []entities.Job, err error) {
	err = s.update(ctx, func(tx *transaction) error {
		for _, id := range keys(s, "jobs", "") {
			if !states[s.index["jobs"][id].State] {
				continue
			}
			j, e := get[entities.Job](s, "jobs", id)
			if e != nil {
				return e
			}
			if !match(j) {
				continue
			}
			// Waking a waiting job only queues it; a secured copy is still
			// claimed solely through its verified lease.
			if !recovery && (j.DestructivePlanID != "" || (j.SignedAuthBound || j.RequiresSignedAuth) && !executableSecuredJob(j)) {
				continue
			}
			j.State, j.Phase, j.Error, j.UpdatedAt, j.NextAttemptAt = "queued", "validation", "", now, nil
			if recovery {
				j.State, j.Phase = "waiting_validation", "waiting_validation"
				j.Error = "node restarted before the operation completed; explicit validation is required"
				j.ETASeconds, j.ETAConfidence = nil, ""
			}
			if e = tx.put("jobs", id, j.PeerNodeID, order(j.CreatedAt), j); e != nil {
				return e
			}
			out = append(out, j)
		}
		return nil
	})
	return
}
func (s *Store) RecoverRunningJobs(ctx context.Context, now time.Time) ([]entities.Job, error) {
	// All automatically runnable work from the prior process lifetime lacks a
	// current authorization. Do not let queued retries or peer/mount wakeups
	// bypass the explicit revalidation already required for interrupted work.
	states := map[string]bool{"running": true, "pause_requested": true, "cancel_requested": true, "queued": true, "waiting_peer": true, "waiting_mount": true}
	return s.changeJobs(ctx, now, states, func(entities.Job) bool { return true }, true)
}
func (s *Store) WakeWaitingPeerJobs(ctx context.Context, id string, now time.Time) ([]entities.Job, error) {
	return s.changeJobs(ctx, now, map[string]bool{"waiting_peer": true}, func(j entities.Job) bool { return j.PeerNodeID == id }, false)
}
func (s *Store) WakeWaitingMountJobs(ctx context.Context, id string, now time.Time) ([]entities.Job, error) {
	return s.changeJobs(ctx, now, map[string]bool{"waiting_mount": true}, func(j entities.Job) bool { return j.MountID == id }, false)
}
func itemKey(item entities.JobItem) string { return item.JobID + "\x00" + item.RelativePath }
func (s *Store) ReplaceJobItems(ctx context.Context, id string, items []entities.JobItem) error {
	return s.update(ctx, func(tx *transaction) error {
		job, err := get[entities.Job](s, "jobs", id)
		if err != nil {
			return err
		}
		if !jobItemsWritable(job) {
			return ErrInUse
		}
		for _, key := range keys(s, "items", id) {
			tx.remove("items", key)
		}
		seen := map[string]bool{}
		for _, item := range items {
			item.JobID = id
			k := itemKey(item)
			if seen[k] {
				return errors.New("duplicate job item")
			}
			seen[k] = true
			if err := tx.put("items", k, id, fmt.Sprintf("%012d", item.Ordinal), item); err != nil {
				return err
			}
		}
		return nil
	})
}
func (s *Store) ListJobItems(ctx context.Context, id string) (out []entities.JobItem, err error) {
	err = s.view(ctx, func() error {
		for _, key := range keys(s, "items", id) {
			v, e := get[entities.JobItem](s, "items", key)
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	return
}
func (s *Store) UpdateJobItem(ctx context.Context, item entities.JobItem) error {
	return s.update(ctx, func(tx *transaction) error {
		job, err := get[entities.Job](s, "jobs", item.JobID)
		if err != nil {
			return err
		}
		if !jobItemsWritable(job) {
			return ErrInUse
		}
		k := itemKey(item)
		if _, ok := s.index["items"][k]; !ok {
			return ErrNotFound
		}
		return tx.put("items", k, item.JobID, fmt.Sprintf("%012d", item.Ordinal), item)
	})
}
func (s *Store) RecordJobEvent(ctx context.Context, event entities.JobEvent) (entities.JobEvent, error) {
	err := s.update(ctx, func(tx *transaction) error {
		if _, ok := s.index["jobs"][event.JobID]; !ok {
			return ErrNotFound
		}
		event.ID = int64(s.sequence + 1)
		key := fmt.Sprintf("%020d", event.ID)
		return tx.put("events", key, event.JobID, key, event)
	})
	return event, err
}
func (s *Store) ListJobEvents(ctx context.Context, after int64, id string, limit int) (out []entities.JobEvent, err error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	err = s.view(ctx, func() error {
		afterKey := fmt.Sprintf("%020d", after)
		ids := keys(s, "events", id)
		start := sort.Search(len(ids), func(i int) bool { return ids[i] > afterKey })
		for _, key := range ids[start:] {
			v, e := get[entities.JobEvent](s, "events", key)
			if e != nil {
				return e
			}
			out = append(out, v)
			if len(out) >= limit {
				break
			}
		}
		return nil
	})
	return
}

// ListJobItemsPage decodes only the requested page, using the ordered index.
func (s *Store) ListJobItemsPage(ctx context.Context, id string, after, limit int) (out []entities.JobItem, next int, err error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	out = []entities.JobItem{}
	err = s.view(ctx, func() error {
		if _, ok := s.index["jobs"][id]; !ok {
			return ErrNotFound
		}
		ids := keys(s, "items", id)
		start := sort.Search(len(ids), func(i int) bool { return s.index["items"][ids[i]].Order >= fmt.Sprintf("%012d", max(after, 0)) })
		for _, key := range ids[start:] {
			if len(out) == limit {
				_, e := fmt.Sscanf(s.index["items"][key].Order, "%d", &next)
				return e
			}
			v, e := get[entities.JobItem](s, "items", key)
			if e != nil {
				return e
			}
			out = append(out, v)
		}
		return nil
	})
	return
}

func (s *Store) JobSummary(ctx context.Context) (summary entities.JobSummary, err error) {
	summary.Counts = map[string]int{}
	err = s.view(ctx, func() error {
		for _, ref := range s.index["jobs"] {
			summary.Counts[ref.State]++
		}
		summary.ObservedAt = time.Now().UTC()
		return nil
	})
	return
}

// consumeMovePlan checks a move plan against the confirmation and marks it used
// by the job. Every mismatch is the same refusal, so a caller learns nothing
// about which part was wrong.
func consumeMovePlan(tx *transaction, s *Store, binding *MovePlanBinding, actorID string, job *entities.Job, key, hash string) error {
	plan, err := get[DestructivePlan](s, "destructive_plans", binding.PlanID)
	if err != nil {
		return ErrInUse
	}
	if plan.Operation != "transfer_move" || plan.SubjectType != binding.SubjectType || plan.SubjectID != actorID || plan.MountID != job.MountID || plan.ConsumedJobID != "" ||
		subtle.ConstantTimeCompare([]byte(plan.TokenHash), []byte(binding.TokenHash)) != 1 || subtle.ConstantTimeCompare([]byte(plan.TreeDigest), []byte(binding.Digest)) != 1 ||
		!binding.Now.Before(plan.ExpiresAt) || binding.Now.Before(plan.CreatedAt) {
		return ErrInUse
	}
	plan.ConsumedJobID, plan.IdempotencyKey, plan.RequestHash = job.ID, key, hash
	job.DestructivePlanID = plan.ID
	return tx.put("destructive_plans", plan.ID, plan.SubjectID, order(plan.CreatedAt), plan)
}
