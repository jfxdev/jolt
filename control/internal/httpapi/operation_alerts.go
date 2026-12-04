package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jfxdev/jolt/control/internal/security"
	"github.com/jfxdev/jolt/control/internal/store"
)

const alertTick = 30 * time.Second

func (s *Server) recordOperationAlert(ctx context.Context, event, node, job, resource, incident string, now time.Time) {
	id := security.Digest(strings.Join([]string{event, node, job, incident}, "\x00"))
	alert := store.OperationAlert{ID: id, Event: event, NodeID: node, JobID: job, ResourceID: resource, CreatedAt: now.Unix()}
	if err := s.store.SaveOperationAlert(ctx, alert, s.config.OperationsWebhookURL != ""); err != nil && ctx.Err() == nil {
		s.log.Warn("save operation alert", "event", event, "error", err)
	}
}

func operationAlertLink(alert store.OperationAlert) string {
	query := url.Values{}
	switch alert.Event {
	case "approval_pending":
		query.Set("tab", "approvals")
		query.Set("approval", alert.ResourceID)
		return "/access?" + query.Encode()
	case "upload_review_pending":
		query.Set("request", alert.ResourceID)
		return "/upload-requests?" + query.Encode()
	case "schedule_failed":
		query.Set("schedule", alert.ResourceID)
		return "/recipes?" + query.Encode()
	default:
		query.Set("node", alert.NodeID)
		query.Set("job", alert.JobID)
		return "/jobs?" + query.Encode()
	}
}

func (s *Server) maySeeOperationAlert(r *http.Request, alert store.OperationAlert) bool {
	switch alert.Event {
	case "approval_pending":
		if !s.config.Approvals {
			return false
		}
		op, err := s.store.GetPendingOperation(r.Context(), alert.ResourceID, time.Now())
		return err == nil && (op.RequesterType == "user" && op.RequesterID == currentUser(r).ID ||
			s.transferCapabilityAllowed(r, approvalsResource, "list"))
	case "upload_review_pending":
		link, err := s.store.UploadRequest(r.Context(), alert.ResourceID)
		return s.config.UploadRequests && err == nil &&
			(link.OwnerID == currentUser(r).ID || currentUser(r).Role == "admin") &&
			s.folderPermission(r, folderLocation{link.NodeID, link.MountID, link.Path}, "create")
	case "schedule_failed":
		return s.config.TransferSchedules && currentUser(r).Role == "admin"
	default:
		base := "nodes/" + alert.NodeID
		return s.transferCapabilityAllowed(r, base, "list") &&
			s.transferCapabilityAllowed(r, base+"/jobs/"+alert.JobID, "read")
	}
}

func (s *Server) listOperationAlerts(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	type alertView struct {
		store.OperationAlert
		Link string `json:"link"`
	}
	items := make([]alertView, 0)
	const limit = 250
	var before store.OperationAlert
	user := currentUser(r)
	now := time.Now().Unix()
	for len(items) < limit {
		alerts, err := s.store.OperationAlerts(r.Context(), user.ID, now, before, limit)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, alert := range alerts {
			if !s.maySeeOperationAlert(r, alert) {
				continue
			}
			if user.Role != "admin" {
				alert.Delivery = ""
			}
			link := operationAlertLink(alert)
			if alert.Event == "approval_pending" && !s.transferCapabilityAllowed(r, approvalsResource, "list") {
				link = "/jobs?approval=" + url.QueryEscape(alert.ResourceID)
			}
			items = append(items, alertView{alert, link})
			if len(items) == limit {
				break
			}
		}
		if len(alerts) < limit {
			break
		}
		before = alerts[len(alerts)-1]
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) markOperationAlertRead(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	alert, err := s.store.OperationAlert(r.Context(), r.PathValue("alertID"), currentUser(r).ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && !s.maySeeOperationAlert(r, alert) {
		writeError(w, r, http.StatusNotFound, "alert_not_found", "Alerta não encontrado.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.store.ReadOperationAlert(r.Context(), alert.ID, currentUser(r).ID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type observedNodeJob struct {
	ID      string    `json:"job_id"`
	State   string    `json:"state"`
	Attempt int       `json:"attempt"`
	Bytes   int64     `json:"bytes_completed"`
	Files   int       `json:"files_completed"`
	Updated time.Time `json:"updated_at"`
}

func (s *Server) observeOperationJob(ctx context.Context, nodeID string, job observedNodeJob, now time.Time) {
	if !validPathIdentifier(job.ID) {
		return
	}
	if job.State != "running" && job.State != "waiting_user_decision" && job.State != "failed" {
		return
	}
	previous, err := s.store.JobObservation(ctx, nodeID, job.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return
	}
	if errors.Is(err, store.ErrNotFound) && job.State == "failed" && now.Sub(job.Updated) > 10*time.Minute {
		return
	}
	progressAt := previous.ProgressAt
	if previous.State != job.State || previous.Bytes != job.Bytes || previous.Files != job.Files ||
		previous.Attempt != job.Attempt || progressAt == 0 || now.Unix()-previous.SeenAt > int64(3*alertTick/time.Second) {
		progressAt = now.Unix()
	}
	current := store.JobObservation{NodeID: nodeID, JobID: job.ID, State: job.State, Bytes: job.Bytes, Files: job.Files, Attempt: job.Attempt, ProgressAt: progressAt, SeenAt: now.Unix()}
	attempt := strconv.Itoa(job.Attempt)
	switch {
	case job.State == "failed":
		s.recordOperationAlert(ctx, "job_failed", nodeID, job.ID, "", attempt, now)
	case job.State == "waiting_user_decision":
		s.recordOperationAlert(ctx, "job_conflict", nodeID, job.ID, "", attempt+":"+strconv.Itoa(job.Files)+":"+strconv.FormatInt(job.Bytes, 10), now)
	case job.State == "running" && now.Unix()-progressAt >= 15*60:
		s.recordOperationAlert(ctx, "job_stalled", nodeID, job.ID, "", strconv.FormatInt(progressAt, 10), now)
	}
	if err := s.store.SaveJobObservation(ctx, current); err != nil && ctx.Err() == nil {
		s.log.Warn("save job observation", "error", err)
	}
}

func (s *Server) collectOperationAlerts(ctx context.Context, now time.Time) {
	nodes, err := s.store.ListNodes(ctx)
	if err != nil {
		s.log.Warn("list nodes for operation alerts", "error", err)
		return
	}
	runFileQueries(len(nodes), func(index int) {
		node := nodes[index]
		for index, state := range []string{"running", "waiting_user_decision", "failed"} {
			before := ""
			for ctx.Err() == nil {
				query := url.Values{"limit": {"500"}, "state": {state}, "before": {before}}
				var body struct {
					Items      []observedNodeJob `json:"items"`
					NextBefore string            `json:"next_before"`
				}
				work, cancel := context.WithTimeout(ctx, 8*time.Second)
				err := s.callNodeJSON(work, node, http.MethodGet, "/api/v1/operations/job-observations?"+query.Encode(), nil, &body, "")
				var nodeError *nodeAPIError
				legacy := index == 0 && before == "" && errors.As(err, &nodeError) && nodeError.StatusCode == http.StatusNotFound
				if legacy {
					err = s.callNodeJSON(work, node, http.MethodGet, "/api/v1/jobs?limit=500", nil, &body, "")
				}
				cancel()
				if err != nil {
					return
				}
				for _, job := range body.Items {
					s.observeOperationJob(ctx, node.ID, job, now)
				}
				if legacy {
					return
				}
				if body.NextBefore == "" || body.NextBefore == before {
					break
				}
				before = body.NextBefore
			}
		}
	})
}

func signOperationWebhook(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp + "."))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) deliverOperationAlerts(ctx context.Context, now time.Time) {
	if s.config.OperationsWebhookURL == "" {
		return
	}
	items, err := s.store.PendingOperationWebhooks(ctx, now.Unix())
	if err != nil {
		s.log.Warn("load operation webhook queue", "error", err)
		return
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	runFileQueries(len(items), func(index int) {
		alert := items[index]
		body, _ := json.Marshal(map[string]any{"event": alert.Event, "id": alert.ID, "link": operationAlertLink(alert)})
		timestamp := strconv.FormatInt(now.Unix(), 10)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.config.OperationsWebhookURL, bytes.NewReader(body))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-Jolt-Event-ID", alert.ID)
			request.Header.Set("X-Jolt-Timestamp", timestamp)
			request.Header.Set("X-Jolt-Signature", signOperationWebhook(s.config.OperationsWebhookSecret, timestamp, body))
			var response *http.Response
			response, err = client.Do(request)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
				response.Body.Close()
				if response.StatusCode < 200 || response.StatusCode >= 300 {
					err = errors.New("webhook rejected delivery")
				}
			}
		}
		alert.Attempts++
		switch {
		case err == nil:
			alert.Delivery = "delivered"
		case alert.Attempts >= 6:
			alert.Delivery = "failed"
		}
		next := now.Add(time.Minute * time.Duration(1<<min(alert.Attempts-1, 5))).Unix()
		if err := s.store.UpdateOperationWebhook(ctx, alert, next); err != nil && ctx.Err() == nil {
			s.log.Warn("update operation webhook queue", "error", err)
		}
		s.registry.Inc("jolt_control_operation_webhook_attempts_total", alert.Delivery)
	})
}

func (s *Server) runOperationAlerts(ctx context.Context) {
	ticker := time.NewTicker(alertTick)
	defer ticker.Stop()
	var lastPrune time.Time
	for {
		now := time.Now().UTC()
		s.collectOperationAlerts(ctx, now)
		s.deliverOperationAlerts(ctx, now)
		if now.Sub(lastPrune) > 24*time.Hour {
			lastPrune = now
			if err := s.store.PruneOperationAlerts(ctx, now.Unix()); err != nil && ctx.Err() == nil {
				s.log.Warn("prune operation alerts", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
