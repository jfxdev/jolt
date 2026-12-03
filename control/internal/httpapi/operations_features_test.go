package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfxdev/jolt/control/internal/config"
	"github.com/jfxdev/jolt/control/internal/security"
	"github.com/jfxdev/jolt/control/internal/store"
)

func TestFolderComparisonKeepsPartialResultsAndRequiresMatchingNodeCapability(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Query().Get("manifest") != "1" {
			t.Errorf("manifest flag missing: %s", request.URL)
		}
		header := make(http.Header)
		header.Set("Content-Type", "application/json")
		if request.URL.Hostname() == "node-a.test" {
			header.Set("X-Jolt-Folder-Manifest", "1")
		}
		name := strings.Repeat("a", 120)
		body := `{"entries":[`
		for i := range 150 {
			if i > 0 {
				body += ","
			}
			body += fmt.Sprintf(`{"name":"%s","path":"%04d-%s","type":"file","size":1}`, name, i, name)
		}
		body += `],"scanned":150}`
		return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	handler, storage, session := testUserHandlerWithClient(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true}, client)
	for _, id := range []string{"node-a", "node-b"} {
		token, err := security.Encrypt(make([]byte, 32), "test-node-token")
		if err != nil {
			t.Fatal(err)
		}
		if err := storage.SaveNode(context.Background(), store.Node{ID: id, Name: id, Endpoint: "http://" + id + ".test", TokenEncrypted: token, State: "online", CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/control-tower/folder-comparison", strings.NewReader(`{"left":{"node_id":"node-a","mount_id":"m","path":""},"right":{"node_id":"node-b","mount_id":"m","path":""}}`))
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var result struct {
		Left  fileQueryResult       `json:"left"`
		Right fileQueryResult       `json:"right"`
		Items []folderComparisonRow `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Left.State != "ok" || result.Right.State != "unsupported" || len(result.Items) != 150 || result.Items[0].State != "inconclusive" {
		t.Fatalf("unexpected comparison (%d): %.500s", w.Code, w.Body.String())
	}
}

func TestTransferScheduleWindowCrossesMidnight(t *testing.T) {
	spec, err := parseTransferCron(store.TransferSchedule{Cron: "0 1 * * *", Timezone: "America/Sao_Paulo", Windows: []store.TransferWindow{{Day: 1, Start: "23:00", End: "02:00"}}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 7, 0, 0, 0, 0, time.UTC)
	want := time.Date(2026, time.December, 8, 4, 0, 0, 0, time.UTC)
	if next := spec.nextOccurrence(now); !next.Equal(want) {
		t.Fatalf("next=%v want %v", next, want)
	}
	if spec.withinWindow(want.Add(time.Hour)) {
		t.Fatal("closing boundary is exclusive")
	}
}

func TestPublicUploadBatchesRequireBothKeysAndRespectLinkQuota(t *testing.T) {
	handler, storage, _ := testUserHandlerConfigured(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true}, nil, func(cfg *config.Config) { cfg.UploadRequests = true })
	ctx := context.Background()
	token, _ := randomUploadKey()
	key, _ := randomUploadKey()
	stranger, _ := randomUploadKey()
	link := store.UploadRequest{ID: "req_one", OwnerID: "admin", NodeID: "node", MountID: "m", Label: "Inbox", TokenHash: security.Digest(token), MaxFiles: 1, MaxBytes: 10, Review: true, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if err := storage.SaveUploadRequest(ctx, link); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, key, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/public/upload-request"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Jolt-Batch-Key", key)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s %s: got %d want %d: %s", method, path, w.Code, status, w.Body)
		}
		return w
	}
	payload := `{"files":[{"name":"file.txt","size":10}]}`
	first := call(http.MethodPost, "/batches", key, payload, http.StatusCreated)
	var batch store.UploadRequestBatch
	if err := json.Unmarshal(first.Body.Bytes(), &batch); err != nil || batch.ID == "" {
		t.Fatalf("missing receipt: %s", first.Body)
	}
	retry := call(http.MethodPost, "/batches", key, payload, http.StatusCreated)
	if !strings.Contains(retry.Body.String(), batch.ID) {
		t.Fatalf("reservation duplicated: %s", retry.Body)
	}
	call(http.MethodGet, "/batches/"+batch.ID, stranger, "", http.StatusNotFound)
	call(http.MethodGet, "/batches/"+batch.ID, key, "", http.StatusOK)
	call(http.MethodPost, "/batches", stranger, payload, http.StatusRequestEntityTooLarge)
	if err := storage.RevokeUploadRequest(ctx, link.ID, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	call(http.MethodGet, "/batches/"+batch.ID, key, "", http.StatusNotFound)
}

func TestOperationWebhookRetriesSameSignedEvent(t *testing.T) {
	_, storage, _ := testUserHandler(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true})
	secret := strings.Repeat("test-", 8)
	var calls atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if got, want := r.Header.Get("X-Jolt-Signature"), signOperationWebhook(secret, r.Header.Get("X-Jolt-Timestamp"), body); got != want {
			t.Errorf("signature=%q want %q", got, want)
		}
		if r.Header.Get("X-Jolt-Event-ID") != "alert-test" || !strings.Contains(string(body), `"id":"alert-test"`) {
			t.Errorf("unstable event identity: %s", body)
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	s, _ := newServerHandler(config.Config{OperationsWebhookURL: receiver.URL, OperationsWebhookSecret: secret}, storage, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	ctx := context.Background()
	now := time.Now().UTC()
	event := store.OperationAlert{ID: "alert-test", Event: "job_failed", NodeID: "node", JobID: "job", CreatedAt: now.Unix()}
	if err := storage.SaveOperationAlert(ctx, event, true); err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveOperationAlert(ctx, event, true); err != nil {
		t.Fatal(err)
	}
	s.deliverOperationAlerts(ctx, now)
	s.deliverOperationAlerts(ctx, now.Add(30*time.Second))
	s.deliverOperationAlerts(ctx, now.Add(2*time.Minute))
	s.deliverOperationAlerts(ctx, now.Add(3*time.Minute))
	if calls.Load() != 2 {
		t.Fatalf("got %d deliveries", calls.Load())
	}
	saved, err := storage.OperationAlert(ctx, event.ID, "admin")
	if err != nil || saved.Delivery != "delivered" || saved.Attempts != 2 {
		t.Fatalf("delivery not durable: %+v %v", saved, err)
	}
}

func TestScheduleOccurrenceClaimIsIdempotentAndDoesNotOverlap(t *testing.T) {
	_, storage, _ := testUserHandler(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true})
	ctx := context.Background()
	first := time.Now().UTC().Truncate(time.Minute)
	second := first.Add(time.Minute)
	schedule := store.TransferSchedule{ID: "schedule-test", Label: "Test", AccountID: "automation", CredentialID: "credential",
		DestinationNodeID: "node", Request: []byte("{}"), Cron: "* * * * *", Timezone: "UTC", Enabled: true, NextAt: first.Unix()}
	if err := storage.CreateSchedule(ctx, schedule); err != nil {
		t.Fatal(err)
	}
	run := store.TransferScheduleRun{ID: "run-first", ScheduleID: schedule.ID, ScheduledAt: first.Unix(), State: "dispatching", UpdatedAt: first.Unix()}
	if err := storage.ClaimScheduleSlot(ctx, schedule, run, second); err != nil {
		t.Fatal(err)
	}
	if err := storage.ClaimScheduleSlot(ctx, schedule, run, second); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("repeated claim: %v", err)
	}
	schedule.NextAt = second.Unix()
	run.ID, run.ScheduledAt = "run-second", second.Unix()
	if err := storage.ClaimScheduleSlot(ctx, schedule, run, second.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	secondRun, err := storage.ScheduleRun(ctx, run.ID)
	if err != nil || secondRun.State != "skipped" || secondRun.Reason != "previous_run_active" {
		t.Fatalf("overlapping occurrence: %+v %v", secondRun, err)
	}
	active, err := storage.ScheduleRuns(ctx, "")
	if err != nil || len(active) != 1 || active[0].ID != "run-first" {
		t.Fatalf("recovery queue: %+v %v", active, err)
	}
}
