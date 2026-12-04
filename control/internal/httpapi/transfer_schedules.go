package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/jfxdev/jolt/control/internal/store"
	"github.com/robfig/cron/v3"
)

const scheduleTick = 15 * time.Second
const scheduleGrace = 2 * time.Minute
const schedulePreviousRunTimeout = 2 * time.Second
const schedulePreviousRunWorkers = 16

type scheduleRunKey struct{}

type transferCron struct {
	cron.Schedule
	location *time.Location
	windows  []store.TransferWindow
}

func parseTransferCron(schedule store.TransferSchedule) (transferCron, error) {
	if len(strings.Fields(schedule.Cron)) != 5 || strings.ContainsAny(schedule.Cron, "\r\n=") ||
		schedule.Timezone == "" || schedule.Timezone == "Local" || len(schedule.Windows) > 28 {
		return transferCron{}, errors.New("informe cinco campos cron, um fuso IANA e até 28 janelas")
	}
	location, err := time.LoadLocation(schedule.Timezone)
	if err != nil {
		return transferCron{}, errors.New("fuso horário inválido")
	}
	spec, err := cron.ParseStandard("CRON_TZ=" + schedule.Timezone + " " + schedule.Cron)
	if err != nil {
		return transferCron{}, errors.New("expressão cron inválida")
	}
	for _, window := range schedule.Windows {
		start, errStart := time.Parse("15:04", window.Start)
		end, errEnd := time.Parse("15:04", window.End)
		if window.Day < 0 || window.Day > 6 || errStart != nil || errEnd != nil || start.Equal(end) || len(window.Start) != 5 || len(window.End) != 5 {
			return transferCron{}, errors.New("use dia de 0 a 6 e horários distintos no formato HH:MM")
		}
	}
	return transferCron{Schedule: spec, location: location, windows: schedule.Windows}, nil
}

func (spec transferCron) withinWindow(instant time.Time) bool {
	if len(spec.windows) == 0 {
		return true
	}
	local := instant.In(spec.location)
	day := int(local.Weekday())
	hourMinute := local.Format("15:04")
	for _, window := range spec.windows {
		if window.Start < window.End {
			if day == window.Day && hourMinute >= window.Start && hourMinute < window.End {
				return true
			}
		} else if (day == window.Day && hourMinute >= window.Start) || (day == (window.Day+1)%7 && hourMinute < window.End) {
			return true
		}
	}
	return false
}

// Only matching slots inside a window are occurrences. Skip ahead by minutes when
// a cron expression never intersects a configured window.
func (spec transferCron) nextOccurrence(after time.Time) time.Time {
	cutoff := after.AddDate(5, 0, 1)
	for candidate := spec.Next(after); !candidate.IsZero() && candidate.Before(cutoff); candidate = spec.Next(candidate) {
		if spec.withinWindow(candidate) {
			return candidate.UTC()
		}
	}
	return time.Time{}
}

func scheduleView(schedule store.TransferSchedule, now time.Time) map[string]any {
	next := make([]time.Time, 0, 5)
	if spec, err := parseTransferCron(schedule); err == nil {
		for candidate := spec.nextOccurrence(now); !candidate.IsZero() && len(next) < 5; candidate = spec.nextOccurrence(candidate) {
			next = append(next, candidate)
		}
	}
	return map[string]any{"schedule": schedule, "next_occurrences": next}
}

func (s *Server) scheduleAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !requireSession(w, r) {
		return false
	}
	if currentUser(r).Role != "admin" {
		writeError(w, r, http.StatusForbidden, "permission_denied", "A gestão de agendas exige um administrador.")
		return false
	}
	if !s.config.TransferSchedules || !s.config.SignedLocalJobs {
		writeError(w, r, http.StatusConflict, "schedules_disabled", "Agendamento exige transferências assinadas e a ativação no Control Tower.")
		return false
	}
	return true
}

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request) {
	if !s.scheduleAdmin(w, r) {
		return
	}
	items, err := s.store.Schedules(r.Context(), nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	result := make([]map[string]any, 0, len(items))
	for _, item := range items {
		result = append(result, scheduleView(item, time.Now()))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": result})
}

func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request) {
	if !s.scheduleAdmin(w, r) {
		return
	}
	var input struct {
		store.TransferSchedule
		RecipeID string `json:"recipe_id"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	item := input.TransferSchedule
	item.Label = strings.TrimSpace(item.Label)
	if item.Label == "" || len(item.Label) > 160 || !validPathIdentifier(item.AccountID) || !validPathIdentifier(item.CredentialID) {
		writeError(w, r, http.StatusBadRequest, "invalid_schedule", "Informe nome, conta e credencial para a agenda.")
		return
	}
	spec, parseErr := parseTransferCron(item)
	if parseErr != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_schedule", parseErr.Error())
		return
	}
	next := spec.nextOccurrence(time.Now())
	if next.IsZero() {
		writeError(w, r, http.StatusBadRequest, "empty_schedule", "O cron não tem horário dentro das janelas nos próximos cinco anos.")
		return
	}
	recipes, err := s.store.TransferRecipes(r.Context(), currentUser(r).ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, recipe := range recipes {
		if recipe.ID == input.RecipeID {
			item.Request = recipe.Request
			item.DestinationNodeID = recipe.DestinationNodeID
			break
		}
	}
	if len(item.Request) == 0 {
		writeError(w, r, http.StatusNotFound, "recipe_not_found", "Receita não encontrada.")
		return
	}
	req, err := s.scheduleRequest(r.Context(), item, "")
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_schedule_credential", "Selecione uma credencial ativa de uma conta de automação.")
		return
	}
	req, _ = s.armApprovalCollector(req)
	req = s.syntheticRequest(req, http.MethodPost, "/api/v1/nodes/"+item.DestinationNodeID+"/transfers/plan", item.Request, nil)
	req.SetPathValue("nodeID", item.DestinationNodeID)
	if _, ok := s.resolveLogicalTransferRequest(w, req, "execute"); !ok {
		return
	}
	probe := &captureWriter{header: make(http.Header)}
	preview := s.syntheticRequest(req, http.MethodPost, req.URL.Path, item.Request, nil)
	preview.SetPathValue("nodeID", item.DestinationNodeID)
	s.planLogicalTransfer(probe, preview)
	if probe.status != http.StatusOK {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(probe.status)
		_, _ = w.Write(probe.body.Bytes())
		return
	}
	item.ID = randomID("schedule")
	item.NextAt = next.Unix()
	if err := s.store.CreateSchedule(r.Context(), item); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "schedule_create", "control-tower/transfer-schedules/"+item.ID, "allowed")
	writeJSON(w, http.StatusCreated, scheduleView(item, time.Now()))
}

func (s *Server) setScheduleEnabled(w http.ResponseWriter, r *http.Request) {
	if !s.scheduleAdmin(w, r) {
		return
	}
	var input struct {
		Enabled *bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	item, err := s.store.Schedule(r.Context(), r.PathValue("scheduleID"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, r, http.StatusNotFound, "schedule_not_found", "Agenda não encontrada.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if input.Enabled == nil {
		writeError(w, r, http.StatusBadRequest, "schedule_enabled_required", "Informe se a agenda deve ficar ativa.")
		return
	}
	if item.Enabled == *input.Enabled {
		writeJSON(w, http.StatusOK, scheduleView(item, time.Now()))
		return
	}
	spec, err := parseTransferCron(item)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	item.Enabled = *input.Enabled
	if err := s.store.SetScheduleEnabled(r.Context(), item.ID, item.Enabled, spec.nextOccurrence(time.Now())); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "schedule_enabled", "control-tower/transfer-schedules/"+item.ID, "allowed")
	writeJSON(w, http.StatusOK, scheduleView(item, time.Now()))
}

func (s *Server) listScheduleRuns(w http.ResponseWriter, r *http.Request) {
	if !s.scheduleAdmin(w, r) {
		return
	}
	items, err := s.store.ScheduleRuns(r.Context(), r.PathValue("scheduleID"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) scheduleRequest(ctx context.Context, item store.TransferSchedule, runID string) (*http.Request, error) {
	digest, err := s.store.ScheduleCredentialHash(ctx, item.AccountID, item.CredentialID)
	if err != nil {
		return nil, err
	}
	account, token, err := s.store.AuthenticateServiceAccount(ctx, digest)
	if err != nil || account.Kind != "automation" || account.ID != item.AccountID || token.ID != item.CredentialID {
		return nil, store.ErrNotFound
	}
	groups, err := s.store.ServiceAccountGroupIDs(ctx, account.ID, true)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, store.ErrNotFound
	}
	ctx = context.WithValue(ctx, userKey, store.User{ID: account.ID, Username: account.Name, Role: "service_account", Enabled: account.Enabled})
	ctx = context.WithValue(ctx, actorTypeKey, "service_account")
	ctx = context.WithValue(ctx, groupKey, groups)
	ctx = context.WithValue(ctx, credentialKey, "token-"+token.ID)
	ctx = context.WithValue(ctx, credentialDigestKey, digest)
	if runID != "" {
		ctx = context.WithValue(ctx, scheduleRunKey{}, runID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/internal/scheduled-transfer", nil)
	if err == nil {
		req.Header.Set("X-Correlation-ID", runID)
	}
	return req, err
}

func (s *Server) scheduledTransfer(r *http.Request, item store.TransferSchedule, body []byte, runID string) (int, string) {
	request := s.syntheticRequest(r, http.MethodPost, "/api/v1/nodes/"+item.DestinationNodeID+"/transfers", body, map[string]string{"Idempotency-Key": runID})
	request.SetPathValue("nodeID", item.DestinationNodeID)
	response := &captureWriter{header: make(http.Header)}
	s.createLogicalTransfer(response, request)
	return response.status, response.body.String()
}

func (s *Server) executeScheduledApproval(r *http.Request, op store.PendingOperation, runID string) (int, string) {
	reject := func(code, message string) (int, string) {
		output := &captureWriter{header: make(http.Header)}
		writeError(output, r, http.StatusConflict, code, message)
		return output.status, output.body.String()
	}
	run, err := s.store.ScheduleRun(r.Context(), runID)
	if err != nil || (run.State != "pending_approval" && run.State != "dispatching") ||
		(run.PendingID != "" && run.PendingID != op.ID) {
		return reject("schedule_run_closed", "A ocorrência não está mais aberta.")
	}
	schedule, err := s.store.Schedule(r.Context(), run.ScheduleID)
	if err != nil || !schedule.Enabled || !s.config.TransferSchedules || schedule.AccountID != op.RequesterID ||
		op.CredentialID != "token-"+schedule.CredentialID {
		return reject("schedule_inactive", "A agenda ou credencial perdeu a autorização.")
	}
	spec, err := parseTransferCron(schedule)
	if err != nil || !spec.withinWindow(time.Now()) {
		return reject("schedule_window_closed", "A janela de execução terminou.")
	}
	automation, err := s.scheduleRequest(r.Context(), schedule, runID)
	if err != nil {
		return reject("schedule_credential_expired", "A credencial da agenda não está ativa.")
	}
	grant := approvedGrant{id: op.ID, set: map[string]bool{}}
	for _, requirement := range op.Requirements {
		if !s.transferCapabilityAllowed(r, requirement.Path, requirement.Capability) {
			return reject("approver_not_allowed", "A identidade de revisão não tem acesso à operação.")
		}
		grant.set[requirementKey(requirement.Path, requirement.Capability)] = true
	}
	automation = automation.WithContext(context.WithValue(automation.Context(), approvedKey{}, grant))
	var before planCounts
	after, status, _ := s.previewTransferCounts(automation, schedule.DestinationNodeID, op.Body)
	if json.Unmarshal(op.Summary, &before) != nil || status != http.StatusOK || after != before {
		return reject("tree_changed", "A prévia da ocorrência mudou. Aguarde uma nova execução da agenda.")
	}
	return s.scheduledTransfer(automation, schedule, op.Body, runID)
}

func (s *Server) runTransferSchedules(ctx context.Context) {
	ticker := time.NewTicker(scheduleTick)
	defer ticker.Stop()
	for {
		s.transferScheduleTick(ctx, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) transferScheduleTick(ctx context.Context, now time.Time) {
	items, err := s.store.Schedules(ctx, &now)
	if err != nil {
		s.log.Warn("list due transfer schedules", "error", err)
		return
	}
	type dueRun struct {
		schedule      store.TransferSchedule
		run, previous store.TransferScheduleRun
		next          time.Time
		admitted      bool
	}
	var ready, waiting []dueRun
	for _, item := range items {
		spec, err := parseTransferCron(item)
		if err != nil {
			continue
		}
		slot := time.Unix(item.NextAt, 0)
		state, reason := "dispatching", ""
		next := spec.nextOccurrence(slot)
		if now.Sub(slot) > scheduleGrace {
			state, reason = "skipped", "missed_while_unavailable"
			next = spec.nextOccurrence(now)
		}
		if next.IsZero() {
			_ = s.store.SetScheduleEnabled(ctx, item.ID, false, now)
			continue
		}
		runID := item.ID + "-" + strconv.FormatInt(slot.Unix(), 10)
		due := dueRun{schedule: item, next: next, run: store.TransferScheduleRun{
			ID: runID, ScheduleID: item.ID, ScheduledAt: slot.Unix(), State: state, Reason: reason, UpdatedAt: now.Unix(),
		}}
		if state == "dispatching" {
			active, err := s.store.ActiveScheduleRun(ctx, item.ID)
			switch {
			case err == nil:
				due.previous = active
				waiting = append(waiting, due)
				continue
			case !errors.Is(err, store.ErrNotFound):
				s.log.Warn("read previous scheduled transfer", "error", err)
				continue
			}
		}
		ready = append(ready, due)
	}
	admit := func(due *dueRun) {
		if err := s.store.ClaimScheduleSlot(ctx, due.schedule, due.run, due.next); err != nil {
			if !errors.Is(err, store.ErrConflict) {
				s.log.Warn("claim scheduled transfer", "error", err)
			}
			return
		}
		stored, err := s.store.ScheduleRun(ctx, due.run.ID)
		if err != nil {
			return
		}
		if stored.State == "skipped" {
			s.registry.Inc("jolt_control_transfer_schedule_outcomes_total", stored.State)
			return
		}
		due.admitted = s.reconcileScheduledRun(ctx, due.schedule, stored, now, false)
	}
	runFileQueries(len(ready), func(index int) { admit(&ready[index]) })

	// Previous-job observations have their own short budget and worker pool.
	// Feed each confirmed occurrence to admission as soon as it is ready.
	if len(waiting) > 0 {
		confirmed := make(chan int, len(waiting))
		go func() {
			defer close(confirmed)
			runBoundedQueries(len(waiting), schedulePreviousRunWorkers, func(index int) {
				due := &waiting[index]
				if s.reconcileScheduledRun(ctx, due.schedule, due.previous, now, true) {
					confirmed <- index
				}
			})
		}()
		runFileQueries(min(len(waiting), 4), func(_ int) {
			for index := range confirmed {
				admit(&waiting[index])
			}
		})
	}

	reconciled := make(map[string]bool)
	for _, candidates := range [][]dueRun{ready, waiting} {
		for _, candidate := range candidates {
			if candidate.previous.ID != "" {
				reconciled[candidate.previous.ID] = true
			}
			if candidate.admitted {
				reconciled[candidate.run.ID] = true
			}
		}
	}
	runs, err := s.store.ScheduleRuns(ctx, "")
	if err != nil {
		s.log.Warn("list scheduled transfer runs", "error", err)
		return
	}
	runFileQueries(len(runs), func(index int) {
		run := runs[index]
		if reconciled[run.ID] {
			return
		}
		item, err := s.store.Schedule(ctx, run.ScheduleID)
		if err != nil {
			return
		}
		s.reconcileScheduledRun(ctx, item, run, now, false)
	})
}

func (s *Server) reconcileScheduledRun(ctx context.Context, item store.TransferSchedule, run store.TransferScheduleRun, now time.Time, observeOnly bool) bool {
	previous := run.State
	timeout := 12 * time.Second
	if observeOnly {
		timeout = schedulePreviousRunTimeout
	}
	work, cancel := context.WithTimeout(ctx, timeout)
	observationErr := s.advanceScheduledRun(work, item, &run, now, observeOnly)
	cancel()

	save, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	run.UpdatedAt = now.Unix()
	if err := s.store.SaveScheduleRun(save, run); err != nil {
		if ctx.Err() == nil {
			s.log.Warn("save scheduled transfer run", "error", err)
		}
		return false
	}
	if previous != run.State && (finalSignedJobState(run.State) || run.State == "skipped") {
		s.registry.Inc("jolt_control_transfer_schedule_outcomes_total", run.State)
	}
	if run.State == "failed" && run.JobID == "" {
		s.recordOperationAlert(save, "schedule_failed", item.DestinationNodeID, "", item.ID, run.ID, now)
	}
	return !observeOnly || observationErr == nil
}

func (s *Server) advanceScheduledRun(ctx context.Context, item store.TransferSchedule, run *store.TransferScheduleRun, now time.Time, observeOnly bool) error {
	op, err := s.store.ScheduledPendingOperation(ctx, run.ID)
	if err == nil && run.State != "submitted" {
		run.PendingID = op.ID
		switch op.State {
		case store.PendingState, store.PendingExecuting:
			run.State = "pending_approval"
			spec, parseErr := parseTransferCron(item)
			if op.State == store.PendingState && (!item.Enabled || parseErr != nil || !spec.withinWindow(now) || !op.ExpiresAt.After(now)) {
				_, _ = s.store.RejectPendingOperation(ctx, op.ID, "system", "schedules", "janela encerrada", now)
				run.State, run.Reason = "skipped", "approval_window_closed"
			}
			return nil
		case store.PendingExecuted:
			if s.applyScheduledResult(run, op.ResultStatus, op.ResultBody) {
				return nil
			}
		case store.PendingRejected, store.PendingExpired, store.PendingFailed:
			run.State, run.Reason = "failed", "approval_"+op.State
			return nil
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	node, err := s.store.GetNode(ctx, item.DestinationNodeID)
	if errors.Is(err, store.ErrNotFound) {
		run.State, run.Reason = "failed", "destination_removed"
		return nil
	}
	if err != nil {
		return err
	}
	jobID := run.JobID
	if jobID == "" {
		jobID = signedTransferJobID("service_account", item.AccountID, run.ID, node.ID)
	}
	var job signedLocalJob
	statusErr := s.callNodeJSON(ctx, node, http.MethodGet, "/api/v1/jobs/"+jobID, nil, &job, run.ID)
	if statusErr == nil && job.ID == jobID {
		run.JobID = jobID
		if finalSignedJobState(job.State) {
			run.State = job.State
			return nil
		}
		// The job is durably present. A dispatch retry can still finish the signed staging while the window is open.
		if run.State != "dispatching" || job.State != "waiting_validation" {
			run.State = "submitted"
			return nil
		}
	} else if statusErr != nil {
		var nodeError *nodeAPIError
		if !errors.As(statusErr, &nodeError) || nodeError.StatusCode != http.StatusNotFound {
			return statusErr
		}
		if run.State == "submitted" {
			run.State, run.Reason = "failed", "job_unavailable"
			return nil
		}
	} else {
		return errors.New("unexpected job in schedule status response")
	}
	if observeOnly {
		return nil
	}
	spec, err := parseTransferCron(item)
	admitAt := time.Now()
	if err != nil || !item.Enabled || !spec.withinWindow(admitAt) || admitAt.Sub(time.Unix(run.ScheduledAt, 0)) > scheduleGrace {
		if run.JobID != "" {
			run.State, run.Reason = "failed", "admission_interrupted"
		} else {
			run.State, run.Reason = "skipped", "dispatch_window_closed"
		}
		return nil
	}
	request, err := s.scheduleRequest(ctx, item, run.ID)
	if err != nil {
		run.State, run.Reason = "failed", "credential_inactive"
		return nil
	}
	status, body := s.scheduledTransfer(request, item, item.Request, run.ID)
	s.applyScheduledResult(run, status, body)
	return nil
}

func (s *Server) applyScheduledResult(run *store.TransferScheduleRun, status int, body string) bool {
	var response struct {
		JobID     string `json:"job_id"`
		PendingID string `json:"pending_operation_id"`
		Error     struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(body), &response)
	switch {
	case status >= 200 && status < 300 && response.JobID != "":
		run.State, run.JobID = "submitted", response.JobID
	case status >= 200 && status < 300 && response.PendingID != "":
		run.State, run.PendingID = "pending_approval", response.PendingID
	case status >= 400 && status < 500:
		run.State, run.Reason = "failed", response.Error.Code
		if run.Reason == "" {
			run.Reason = fmt.Sprintf("http_%d", status)
		}
	default:
		return false
	}
	return true
}
