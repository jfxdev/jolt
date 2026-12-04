package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfxdev/jolt/control/internal/config"
	"github.com/jfxdev/jolt/control/internal/rbac"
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

func TestFolderComparisonHidesBlockedEntriesWithoutClaimingAbsence(t *testing.T) {
	left := fileQueryResult{State: "ok", Entries: []fileQueryEntry{
		{Path: "visible-left", Type: "file"},
		{Path: "visible-right", Type: "file", Blocked: true, Size: 123},
		{Path: "hidden", Type: "file", Blocked: true},
	}}
	right := fileQueryResult{State: "ok", Entries: []fileQueryEntry{
		{Path: "visible-left", Type: "file", Blocked: true, Size: 456},
		{Path: "visible-right", Type: "file"},
		{Path: "right-only", Type: "file"},
	}}
	rows := compareFileRows(left, right)
	if len(rows) != 3 || rows[0].State != "right_only" ||
		rows[1].State != "inconclusive" || rows[1].Right != nil ||
		rows[2].State != "inconclusive" || rows[2].Left != nil {
		t.Fatalf("unexpected comparison: %+v", rows)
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

func TestUploadReviewUsesCurrentFolderAndFilePermissions(t *testing.T) {
	actor := store.User{ID: "owner", Username: "owner", Role: "operator", Enabled: true}
	handler, storage, session := testUserHandlerConfigured(t, actor, nil, func(cfg *config.Config) { cfg.UploadRequests = true })
	ctx := context.Background()
	now := time.Now()
	folder := "nodes/node/files/mounts/m"
	policy := store.Policy{ID: "upload", Name: "upload", CreatedAt: now, UpdatedAt: now, Rules: []rbac.Rule{
		{Path: "nodes/node", Capabilities: []string{"list"}},
		{Path: folder, Capabilities: []string{"create"}},
		{Path: folder + "/visible.txt", Capabilities: []string{"create"}},
		{Path: folder + "/restricted.txt", Capabilities: []string{"deny"}},
	}}
	if err := storage.CreatePolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	if err := storage.SetSubjectPolicies(ctx, "user", actor.ID, []string{policy.ID}); err != nil {
		t.Fatal(err)
	}
	token, _ := randomUploadKey()
	batchKey, _ := randomUploadKey()
	link := store.UploadRequest{ID: "req_test", OwnerID: actor.ID, NodeID: "node", MountID: "m", Review: true,
		TokenHash: security.Digest(token), MaxFiles: 2, MaxBytes: 2, ExpiresAt: now.Add(time.Hour).Unix()}
	if err := storage.SaveUploadRequest(ctx, link); err != nil {
		t.Fatal(err)
	}
	batch := store.UploadRequestBatch{ID: "batch-test", RequestID: link.ID, KeyHash: security.Digest(batchKey), State: "pending_review",
		CreatedAt: now.Unix(), Files: []store.UploadRequestFile{
			{ID: "upl_visible", Name: "visible.txt", Size: 1, State: "sealed"},
			{ID: "upl_restricted", Name: "restricted.txt", Size: 1, State: "sealed"},
		}}
	if _, err := storage.CreateUploadBatch(ctx, link, batch); err != nil {
		t.Fatal(err)
	}
	submit := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/public/upload-request/batches/"+batch.ID+"/submit", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Jolt-Batch-Key", batchKey)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	if err := storage.UpdateUploadBatch(ctx, batch.ID, "publishing"); err != nil {
		t.Fatal(err)
	}
	retry := submit()
	if retry.Code != http.StatusOK || !strings.Contains(retry.Body.String(), `"state":"publishing"`) {
		t.Fatalf("publishing resubmit: %d %s", retry.Code, retry.Body)
	}
	if err := storage.UpdateUploadBatch(ctx, batch.ID, "pending_review"); err != nil {
		t.Fatal(err)
	}
	review := "/api/v1/control-tower/upload-requests/" + link.ID + "/batches/" + batch.ID
	for range 2 {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, authenticatedRequest(http.MethodPost, review, session, []byte(`{"action":"reject"}`)))
		var result store.UploadRequestBatch
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Files) != 1 || result.Files[0].ID != "upl_visible" {
			t.Fatalf("review receipt: %d %s", w.Code, w.Body)
		}
	}
	if err := storage.SetSubjectPolicies(ctx, "user", actor.ID, nil); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, authenticatedRequest(http.MethodPost, review, session, []byte(`{"action":"reject"}`)))
	if w.Code != http.StatusForbidden {
		t.Fatalf("managed receipt after permission removal: %d", w.Code)
	}
	w = submit()
	if w.Code != http.StatusForbidden {
		t.Fatalf("public receipt after permission removal: %d", w.Code)
	}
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
		timestamp := r.Header.Get("X-Jolt-Timestamp")
		mac := hmac.New(sha256.New, []byte(secret))
		fmt.Fprintf(mac, "%s.%s", timestamp, body)
		if got, want := r.Header.Get("X-Jolt-Signature"), "sha256="+hex.EncodeToString(mac.Sum(nil)); timestamp == "" || got == "" || got != want {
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

func TestOperationAlertLimitIgnoresInvisibleRows(t *testing.T) {
	handler, storage, session := testUserHandler(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true})
	ctx := context.Background()
	now := time.Now().Unix()
	for index := range 250 {
		alert := store.OperationAlert{ID: fmt.Sprintf("hidden-%03d", index), Event: "schedule_failed", CreatedAt: now}
		if err := storage.SaveOperationAlert(ctx, alert, false); err != nil {
			t.Fatal(err)
		}
	}
	alert := store.OperationAlert{ID: "visible", Event: "job_failed", NodeID: "node", JobID: "job", CreatedAt: now - 1}
	if err := storage.SaveOperationAlert(ctx, alert, false); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/control-tower/operation-alerts", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	var result struct{ Items []store.OperationAlert }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Items) != 1 || result.Items[0].ID != "visible" {
		t.Fatalf("filtered alerts: %d %.500s", w.Code, w.Body)
	}
}

func TestExpiredUploadCleanupReconcilesBeforeDiscarding(t *testing.T) {
	_, storage, _ := testUserHandler(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true})
	ctx := context.Background()
	now := time.Now()
	key := make([]byte, 32)
	token, err := security.Encrypt(key, "test-node-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveNode(ctx, store.Node{ID: "node", Name: "node", Endpoint: "http://node.test", TokenEncrypted: token, State: "online", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	link := store.UploadRequest{ID: "req_test", OwnerID: "admin", NodeID: "node", MountID: "m", TokenHash: "test", MaxFiles: 2, MaxBytes: 2, ExpiresAt: now.Add(-time.Minute).Unix()}
	if err := storage.SaveUploadRequest(ctx, link); err != nil {
		t.Fatal(err)
	}
	checksum := strings.Repeat("a", 64)
	batch := store.UploadRequestBatch{ID: "batch-test", RequestID: link.ID, KeyHash: "key", State: "publishing", CreatedAt: now.Unix(), Files: []store.UploadRequestFile{
		{ID: "upl_first", Name: "first", Size: 1, State: "publishing", Checksum: checksum},
		{ID: "upl_second", Name: "second", Size: 1, State: "publishing", Checksum: checksum},
	}}
	if _, err := storage.CreateUploadBatch(ctx, link, batch); err != nil {
		t.Fatal(err)
	}
	for _, file := range batch.Files {
		if err := storage.UpdateUploadRequestFile(ctx, file); err != nil {
			t.Fatal(err)
		}
	}
	if err := storage.DeleteNode(ctx, link.NodeID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("node removal with unresolved publications: %v", err)
	}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		switch request.Method {
		case http.MethodGet:
			body := `{"state":"unpublished"}`
			if strings.Contains(request.URL.Path, "upl_first") {
				body = fmt.Sprintf(`{"state":"completed","checksum":%q}`, checksum)
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		case http.MethodDelete:
			stored, err := storage.UploadBatch(request.Context(), batch.ID, link.ID)
			if err != nil {
				return nil, err
			}
			for _, file := range stored.Files {
				if strings.HasSuffix(request.URL.Path, file.ID) && file.State != "published" && file.State != "rejected" {
					t.Errorf("deleted %s before persisting its outcome", file.ID)
				}
			}
			return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
		default:
			t.Errorf("cleanup unexpectedly requested %s %s", request.Method, request.URL.Path)
			return nil, errors.New("unexpected cleanup request")
		}
	})}
	s, _ := newServerHandler(config.Config{EncryptionKey: key}, storage, slog.New(slog.NewTextHandler(io.Discard, nil)), client)
	s.cleanupUploadRequests(ctx)
	stored, err := storage.UploadBatch(ctx, batch.ID, link.ID)
	if err != nil || stored.State != "partially_published" || len(stored.Files) != 2 ||
		stored.Files[0].State != "published" || stored.Files[1].State != "rejected" ||
		!stored.Files[0].Cleaned || !stored.Files[1].Cleaned {
		t.Fatalf("reconciled batch: %+v %v", stored, err)
	}
	if err := storage.DeleteNode(ctx, link.NodeID); err != nil {
		t.Fatalf("node removal after cleanup: %v", err)
	}
}

func TestScheduleRefreshesPreviousJobBeforeClaim(t *testing.T) {
	_, storage, _ := testUserHandler(t, store.User{ID: "admin", Username: "admin", Role: "admin", Enabled: true})
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Minute)
	key := make([]byte, 32)
	token, err := security.Encrypt(key, "test-node-token")
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.SaveNode(ctx, store.Node{ID: "node", Name: "node", Endpoint: "http://node.test", TokenEncrypted: token, State: "online", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	first := now.Add(-time.Minute)
	schedule := store.TransferSchedule{ID: "schedule-test", Label: "Test", AccountID: "automation", CredentialID: "credential",
		DestinationNodeID: "node", Request: []byte("{}"), Cron: "* * * * *", Timezone: "UTC", Enabled: true, NextAt: first.Unix()}
	if err := storage.CreateSchedule(ctx, schedule); err != nil {
		t.Fatal(err)
	}
	run := store.TransferScheduleRun{ID: "run-first", ScheduleID: schedule.ID, JobID: "job-first", ScheduledAt: first.Unix(), State: "submitted", UpdatedAt: first.Unix()}
	if err := storage.ClaimScheduleSlot(ctx, schedule, run, now); err != nil {
		t.Fatal(err)
	}
	ready := schedule
	ready.ID, ready.NextAt = "ready-schedule", now.Unix()
	if err := storage.CreateSchedule(ctx, ready); err != nil {
		t.Fatal(err)
	}
	readyRunID := ready.ID + "-" + strconv.FormatInt(now.Unix(), 10)
	readyJobID := signedTransferJobID("service_account", ready.AccountID, readyRunID, ready.DestinationNodeID)
	var readyAdmitted atomic.Bool
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		id := strings.TrimPrefix(request.URL.Path, "/api/v1/jobs/")
		if id == readyJobID {
			readyAdmitted.Store(true)
		}
		if id == run.JobID && !readyAdmitted.Load() {
			t.Error("the unblocked schedule had to wait for an unrelated prior run")
		}
		body := fmt.Sprintf(`{"job_id":%q,"state":"completed"}`, id)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	s, _ := newServerHandler(config.Config{EncryptionKey: key}, storage, slog.New(slog.NewTextHandler(io.Discard, nil)), client)
	s.transferScheduleTick(ctx, now)
	runs, err := storage.ScheduleRuns(ctx, schedule.ID)
	if err != nil || len(runs) != 2 || runs[1].State != "completed" || runs[0].State != "completed" {
		t.Fatalf("scheduled runs: %+v %v", runs, err)
	}
	if !readyAdmitted.Load() {
		t.Fatal("the unblocked schedule did not dispatch")
	}
}

func TestScheduleDispatchesBehindSlowPreviousRunChecks(t *testing.T) {
	fake := &transferFake{sourceIdentity: "source", destinationCaps: transferCaps}
	_, server, storage, _ := transferRouteHarness(t, fake)
	ctx := context.Background()
	now := time.Now().UTC()
	account := store.ServiceAccount{ID: "automation", Name: "automation", Kind: "automation", Enabled: true, CreatedAt: now, UpdatedAt: now}
	group := store.AccessGroup{ID: "copy-nodes", Name: "copy-nodes", Enabled: true, CreatedAt: now, UpdatedAt: now}
	policy := store.Policy{ID: "copy-files", Name: "copy-files", CreatedAt: now, UpdatedAt: now, Rules: []rbac.Rule{
		{Path: "nodes/source/files/mounts/source-media/**", Capabilities: []string{"list", "read"}},
		{Path: "nodes/destination/files/mounts/incoming/**", Capabilities: []string{"list", "create"}},
		{Path: "nodes/destination/transfers", Capabilities: []string{"create", "execute"}},
	}}
	for _, setup := range []func() error{
		func() error { return storage.CreateServiceAccount(ctx, account) },
		func() error {
			return storage.CreateServiceAccountToken(ctx, store.ServiceAccountToken{
				ID: "credential", ServiceAccountID: account.ID, Name: "schedule", TokenHash: security.Digest("test-credential"), CreatedAt: now,
			}, false)
		},
		func() error { return storage.CreateAccessGroup(ctx, group) },
		func() error { return storage.SetAccessGroupNodes(ctx, group.ID, []string{"source", "destination"}) },
		func() error { return storage.CreatePolicy(ctx, policy) },
		func() error { return storage.SetAccessGroupPolicies(ctx, group.ID, []string{policy.ID}) },
		func() error { return storage.SetServiceAccountGroups(ctx, account.ID, []string{group.ID}) },
	} {
		if err := setup(); err != nil {
			t.Fatal(err)
		}
	}

	// Place the healthy schedule behind enough slow predecessors to fill
	// multiple waves. Start close to the deadline to keep the test short.
	const slow = 44
	slot := time.Now().UTC().Add(-scheduleGrace + 10*time.Second).Truncate(time.Second)
	previous := slot.Add(-time.Minute)
	const healthy = "zz-healthy"
	for index := range slow + 1 {
		id := healthy
		if index < slow {
			id = fmt.Sprintf("slow-%02d", index)
		}
		item := store.TransferSchedule{ID: id, Label: id, AccountID: account.ID, CredentialID: "credential",
			DestinationNodeID: "destination", Request: []byte(transferPayload), Cron: "* * * * *",
			Timezone: "UTC", Enabled: true, NextAt: previous.Unix()}
		if err := storage.CreateSchedule(ctx, item); err != nil {
			t.Fatal(err)
		}
		run := store.TransferScheduleRun{ID: id + "-prior", ScheduleID: id, JobID: id + "-job",
			ScheduledAt: previous.Unix(), State: "submitted", UpdatedAt: previous.Unix()}
		if err := storage.ClaimScheduleSlot(ctx, item, run, slot); err != nil {
			t.Fatal(err)
		}
	}
	newRunID := healthy + "-" + strconv.FormatInt(slot.Unix(), 10)
	newJobID := signedTransferJobID("service_account", account.ID, newRunID, "destination")
	var expiredChecks atomic.Int32
	var created atomic.Bool
	nodeAPI := server.client.Transport
	server.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/api/v1/jobs/slow-"):
			<-r.Context().Done()
			expiredChecks.Add(1)
			return nil, r.Context().Err()
		case r.URL.Path == "/api/v1/jobs/"+healthy+"-job":
			if expiredChecks.Load() == 0 {
				t.Error("healthy predecessor checked before any slow worker finished")
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
				`{"job_id":"zz-healthy-job","state":"completed"}`))}, nil
		case r.URL.Path == "/api/v1/jobs/"+newJobID && !created.Load():
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/transfers/signed-pull/batch":
			created.Store(true)
		}
		return nodeAPI.RoundTrip(r)
	})

	server.transferScheduleTick(ctx, time.Now().UTC())
	run, err := storage.ScheduleRun(ctx, newRunID)
	if err != nil || run.State != "submitted" || run.JobID != newJobID || len(fake.createHeaders) != 1 ||
		fake.createHeaders[0].Get("Idempotency-Key") != newJobID {
		t.Fatalf("healthy occurrence did not create its signed job: %+v, err=%v, creates=%d", run, err, len(fake.createHeaders))
	}
	if expiredChecks.Load() != slow {
		t.Fatalf("slow predecessors checked %d times, want %d", expiredChecks.Load(), slow)
	}
	unverifiedRunID := "slow-00-" + strconv.FormatInt(slot.Unix(), 10)
	if _, err := storage.ScheduleRun(ctx, unverifiedRunID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("occurrence with an unverified predecessor was claimed: %v", err)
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
