package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfxdev/jolt/backend/internal/entities"
	"github.com/jfxdev/jolt/backend/internal/infra/config"
	"github.com/jfxdev/jolt/backend/internal/infra/metrics"
	"github.com/jfxdev/jolt/backend/internal/infra/state"
	"github.com/jfxdev/jolt/backend/internal/services/filesystem"
	"github.com/jfxdev/jolt/backend/internal/services/grants"
	"github.com/jfxdev/jolt/backend/internal/services/jobs"
	"github.com/jfxdev/jolt/backend/internal/services/pairing"
)

func TestStagedUploadIsPrivateUntilPublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	storage, err := state.Open(filepath.Join(t.TempDir(), "state"), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer storage.Close()
	files := filesystem.New(storage)
	if _, err := files.SaveMount(ctx, entities.Mount{ID: "m", Name: "media", LocalPath: root, Mode: "read_write", Enabled: true, Published: true}); err != nil {
		t.Fatal(err)
	}
	identity := entities.Identity{NodeID: "node"}
	cfg := config.Config{ControlTowerToken: "secret", UploadMaxSessions: 16, UploadMaxReservedBytes: 1 << 20, UploadSessionTTL: time.Hour}
	handler := New(cfg, identity, files, jobs.New(storage, files), pairing.New(storage, identity), grants.New(storage, files), slog.New(slog.NewTextHandler(io.Discard, nil)), storage, metrics.NewRegistry())
	base := "/api/v1/ingress/m/req_test/upl_test"
	regular := "/api/v1/mounts/m/files/uploads"
	call := func(method, target, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, target, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer secret")
		request.Header.Set("X-Jolt-Ingress-Expires", time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		if method == http.MethodPatch {
			request.Header.Set("Content-Range", "bytes 0-2/3")
		}
		recorder := &signedUploadRecorder{httptest.NewRecorder()}
		handler.ServeHTTP(recorder, request)
		if recorder.Code != status {
			t.Fatalf("%s %s: got %d want %d, %s", method, target, recorder.Code, status, recorder.Body)
		}
		return recorder.ResponseRecorder
	}
	call(http.MethodPut, base, `{"path":"notes.txt","size":3}`, http.StatusCreated)
	call(http.MethodPut, base, `{"path":"notes.txt","size":3}`, http.StatusOK)
	call(http.MethodGet, regular+"/upl_test", "", http.StatusNotFound)
	call(http.MethodPost, regular+"/upl_test/complete", "", http.StatusNotFound)
	if response := call(http.MethodGet, regular, "", http.StatusOK); strings.Contains(response.Body.String(), "upl_test") {
		t.Fatalf("private upload appeared in list: %s", response.Body)
	}
	call(http.MethodPost, base+"/publish", "", http.StatusConflict)
	call(http.MethodPatch, base, "abc", http.StatusOK)
	verified := call(http.MethodGet, base+"/verification", "", http.StatusOK)
	if !strings.Contains(verified.Body.String(), `"offset":3`) {
		t.Fatalf("verification is missing durable bytes: %s", verified.Body)
	}
	sealed := call(http.MethodPost, base+"/seal", "", http.StatusOK)
	var value entities.UploadSession
	if err := json.Unmarshal(sealed.Body.Bytes(), &value); err != nil || value.State != "sealed" || len(value.Checksum) != 64 {
		t.Fatalf("seal did not retain checksum: %s (%v)", sealed.Body, err)
	}
	if _, err := os.Stat(filepath.Join(root, "notes.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file appeared before review: %v", err)
	}
	call(http.MethodPatch, base, "abc", http.StatusConflict)
	call(http.MethodPost, base+"/publish", "", http.StatusCreated)
	call(http.MethodPost, base+"/publish", "", http.StatusCreated)
	if bytes, err := os.ReadFile(filepath.Join(root, "notes.txt")); err != nil || string(bytes) != "abc" {
		t.Fatalf("published file = %q, %v", bytes, err)
	}
	if jobs, err := storage.ListJobs(ctx, 10); err != nil || len(jobs) != 0 {
		t.Fatalf("private chunk created visible jobs: %v %v", jobs, err)
	}
}
