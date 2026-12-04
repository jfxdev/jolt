package httpapi

import (
	"context"
	"errors"
	"fmt"
	"github.com/jfxdev/jolt/backend/internal/contracts"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jfxdev/jolt/backend/internal/entities"
	"github.com/jfxdev/jolt/backend/internal/signedauth"

	"github.com/jfxdev/jolt/backend/internal/services/filesystem"
	"github.com/jfxdev/jolt/backend/internal/services/jobs"
)

func contextWithTimeout(r *http.Request, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return context.WithCancel(r.Context())
	}
	return context.WithTimeout(r.Context(), timeout)
}

type createUploadRequest struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Overwrite bool   `json:"overwrite"`
	Checksum  string `json:"checksum"`
	ChunkSize int64  `json:"chunk_size"`
}

// createUploadSession opens a resumable upload. The client declares the total
// size up front so the node can cap what it writes and verify completeness,
// which is what makes a resumed upload trustworthy.
func (s *Server) createUploadSession(w http.ResponseWriter, r *http.Request) {
	var request createUploadRequest
	if !decodeJSON(w, r, &request) {
		return
	}
	if request.Size < 0 {
		writeError(w, r, http.StatusBadRequest, "invalid_size", "size não pode ser negativo.", nil)
		return
	}
	if request.Checksum != "" && !isHexSHA256(request.Checksum) {
		writeError(w, r, http.StatusBadRequest, "invalid_checksum",
			"checksum precisa ser um SHA-256 hexadecimal.", nil)
		return
	}
	mountID := r.PathValue("mountID")
	s.uploadAdmission.Lock()
	defer s.uploadAdmission.Unlock()
	uploadID := newUploadID()
	ingress, staged := r.Context().Value(ingressKey{}).(ingressUpload)
	if staged {
		uploadID = r.PathValue("uploadID")
		current, err := s.store.GetUploadSession(r.Context(), uploadID)
		if err == nil {
			if current.IngressID != ingress.id || current.MountID != mountID || current.Destination != request.Path || current.Size != request.Size {
				writeError(w, r, http.StatusConflict, "upload_id_in_use", "Identificador de envio em uso.", nil)
				return
			}
			writeJSON(w, http.StatusOK, current)
			return
		}
		if !errors.Is(err, contracts.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
	}
	filter := signedAccessFilter(r)
	if filter != nil {
		candidate := entities.UploadSession{ID: uploadID, MountID: mountID, Destination: request.Path, Overwrite: request.Overwrite}
		if err := s.files.ValidateUploadDestinationFiltered(r.Context(), candidate, filter); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if err := s.cleanupRejectedUploads(r.Context(), mountID); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.admitUpload(w, r, mountID, request.Path, request.Size) {
		return
	}

	// Resolving now rejects a traversing or unwritable destination before a
	// session row exists, so an invalid upload never occupies a destination.
	if _, err := s.files.UploadOffset(r.Context(), mountID, request.Path, "probe"); err != nil {
		s.fail(w, r, err)
		return
	}
	now := time.Now().UTC()
	chunkSize := request.ChunkSize
	if chunkSize <= 0 || chunkSize > s.config.CopyChunkSize {
		chunkSize = s.config.CopyChunkSize
	}
	session := entities.UploadSession{
		State: "open", ID: uploadID, MountID: mountID, Destination: request.Path,
		Size: request.Size, Overwrite: request.Overwrite, Checksum: request.Checksum,
		ChunkSize: chunkSize, CorrelationID: r.Header.Get("X-Correlation-ID"),
		CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(s.config.UploadSessionTTL),
	}
	if staged {
		session.IngressID, session.ExpiresAt, session.Overwrite = ingress.id, ingress.expiresAt, false
	}
	if binding, ok := r.Context().Value(signedUploadIdentityKey{}).(signedauth.Binding); ok {
		session.AuthorizationActorID, session.AuthorizationCredentialID = binding.ActorID, binding.CredentialID
	}
	if err := s.store.CreateUploadSession(r.Context(), session); err != nil {
		if errors.Is(err, contracts.ErrUploadSessionExists) {
			writeError(w, r, http.StatusConflict, "upload_in_progress",
				"Outro upload retomável já está enviando para este caminho.", nil)
			return
		}
		s.fail(w, r, err)
		return
	}
	s.registry.Inc("jolt_uploads_started_total")
	writeJSON(w, http.StatusCreated, session)
}

// getUploadSession reports the durable offset so a client that lost its state
// knows exactly where to resume.
func (s *Server) getUploadSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	offset, err := s.files.UploadOffset(r.Context(), session.MountID, session.Destination, session.ID)
	if session.State == "completed" || session.State == "publishing" || session.State == "sealed" {
		offset = session.Size
		err = nil
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	session.Offset = offset
	if r.Header.Get("X-Jolt-Internal-Upload-Binding") == "1" {
		writeJSON(w, http.StatusOK, struct {
			entities.UploadSession
			ActorID      string `json:"authorization_actor_id"`
			CredentialID string `json:"authorization_credential_id"`
			Revision     uint64 `json:"authorization_revision"`
		}{session, session.AuthorizationActorID, session.AuthorizationCredentialID, session.AuthorizationRevision})
		return
	}
	writeJSON(w, http.StatusOK, session)
}

func (s *Server) listUploadSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.store.ListUploadSessions(r.Context(), r.PathValue("mountID"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	visible := sessions[:0]
	for _, session := range sessions {
		if session.State == "rejected" || session.IngressID != "" {
			continue
		}
		hidden, err := s.files.IsHiddenPath(r.Context(), session.MountID, session.Destination)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if !hidden {
			visible = append(visible, session)
		}
	}
	sessions = visible
	for index := range sessions {
		if sessions[index].State == "publishing" {
			sessions[index].Offset = sessions[index].Size
			continue
		}
		offset, offsetErr := s.files.UploadOffset(r.Context(), sessions[index].MountID,
			sessions[index].Destination, sessions[index].ID)
		if offsetErr == nil {
			sessions[index].Offset = offset
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

var contentRangePattern = regexp.MustCompile(`^bytes (\d+)-(\d+)/(\d+|\*)$`)

// appendUploadChunk writes one chunk at the offset named by Content-Range. A
// mismatch answers 409 with the real offset in X-Jolt-Upload-Offset so the
// client can seek instead of guessing or restarting from zero.
func (s *Server) appendUploadChunk(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	if session.State == "completed" || session.State == "publishing" || session.State == "sealed" {
		writeError(w, r, http.StatusConflict, "upload_publishing", "O upload já está em conclusão.", nil)
		return
	}
	filter := signedAccessFilter(r)
	if filter != nil {
		if err := s.files.ValidateUploadDestinationFiltered(r.Context(), session, filter); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if r.ContentLength > session.ChunkSize {
		writeError(w, r, http.StatusRequestEntityTooLarge, "upload_chunk_too_large", "O chunk excede o limite da sessão.", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, session.ChunkSize)
	offset, _, err := parseContentRange(r.Header.Get("Content-Range"), session.Size)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_content_range",
			"Content-Range precisa ser bytes <inicio>-<fim>/<total>.", nil)
		return
	}
	var job entities.Job
	if session.IngressID == "" {
		job, _, err = s.jobs.CreateInline(r.Context(), jobsCreateUpload(session), "")
		if err != nil {
			s.fail(w, r, err)
			return
		}
		defer s.jobs.ReleaseBandwidthLimiter(job.ID)
	}
	var written int64
	var appendErr error
	if filter != nil {
		written, appendErr = s.files.AppendUploadFiltered(r.Context(), session, offset, r.Body, filter, s.jobs.BandwidthLimiter(job))
	} else {
		written, appendErr = s.files.AppendUpload(r.Context(), session.MountID, session.Destination,
			session.ID, offset, session.Size, r.Body, s.jobs.BandwidthLimiter(job))
	}
	if session.IngressID == "" {
		_ = s.jobs.Complete(r.Context(), &job, written-offset, appendErr)
	}
	if appendErr != nil {
		var maxError *http.MaxBytesError
		if errors.As(appendErr, &maxError) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "upload_chunk_too_large", "O chunk excede o limite da sessão.", nil)
			return
		}
		if errors.Is(appendErr, filesystem.ErrOffsetMismatch) {
			w.Header().Set("X-Jolt-Upload-Offset", strconv.FormatInt(written, 10))
			writeError(w, r, http.StatusConflict, "upload_offset_mismatch",
				fmt.Sprintf("O upload está em %d bytes.", written), map[string]any{"offset": written})
			return
		}
		s.fail(w, r, appendErr)
		return
	}
	s.registry.Add("jolt_upload_bytes_total", written-offset)
	now := time.Now().UTC()
	expiry := now.Add(s.config.UploadSessionTTL)
	if session.IngressID != "" {
		expiry = session.ExpiresAt
	}
	if err := s.store.TouchUploadSession(r.Context(), session.ID, now, expiry); err != nil && !errors.Is(err, contracts.ErrNotFound) {
		s.fail(w, r, err)
		return
	}
	session.Offset = written
	w.Header().Set("X-Jolt-Upload-Offset", strconv.FormatInt(written, 10))
	writeJSON(w, http.StatusOK, session)
}

// completeUploadSession verifies and publishes the assembled file.
func (s *Server) completeUploadSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	if session.State == "completed" {
		writeUploadReceipt(w, session)
		return
	}
	filter := signedAccessFilter(r)
	prepared := false
	if session.State != "publishing" {
		var digest string
		var err error
		if filter != nil {
			digest, err = s.files.PrepareUploadFiltered(r.Context(), session, filter)
		} else {
			digest, err = s.files.PrepareUpload(r.Context(), session)
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if session.Checksum != "" && digest != session.Checksum {
			s.fail(w, r, filesystem.ErrInvalid)
			return
		}
		session.State, session.PublishChecksum = "publishing", digest
		session.UpdatedAt = time.Now().UTC()
		if session.IngressID == "" {
			session.ExpiresAt = session.UpdatedAt.Add(s.config.UploadSessionTTL)
		}
		if err := s.store.UpdateUploadSession(r.Context(), session); err != nil {
			s.fail(w, r, err)
			return
		}
		prepared = true
	}
	published, err := s.files.PublishedUpload(r.Context(), session)
	if err == nil && !published {
		checksum := session.PublishChecksum
		if prepared {
			// The session lock excludes appends since PrepareUpload verified this
			// partial. A recovered publishing intent must still verify its digest.
			checksum = ""
		}
		if filter != nil {
			_, _, err = s.files.CompleteUploadFiltered(r.Context(), session, checksum, filter)
		} else {
			_, _, err = s.files.CompleteUpload(r.Context(), session.MountID, session.Destination, session.ID, session.Size, checksum, session.Overwrite)
		}
	}
	if err != nil {
		if errors.Is(err, filesystem.ErrUploadContentRejected) {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			session.State, session.UpdatedAt = "rejected", time.Now().UTC()
			cleanupErr := s.store.UpdateUploadSession(cleanupCtx, session)
			if cleanupErr == nil {
				cleanupErr = s.cleanupRejectedUpload(cleanupCtx, session)
			}
			cancel()
			if cleanupErr != nil {
				s.fail(w, r, cleanupErr)
				return
			}
		}
		s.registry.Inc("jolt_uploads_failed_total")
		s.fail(w, r, err)
		return
	}
	now := time.Now().UTC()
	session.State, session.CompletedAt, session.UpdatedAt, session.Offset, session.Checksum = "completed", &now, now, session.Size, session.PublishChecksum
	session.ExpiresAt = now.Add(s.config.UploadSessionTTL)
	if err := s.store.UpdateUploadSession(r.Context(), session); err != nil {
		s.fail(w, r, err)
		return
	}
	s.registry.Inc("jolt_uploads_completed_total")
	writeUploadReceipt(w, session)
}

// abortUploadSession discards a resumable upload and its partial file.
func (s *Server) abortUploadSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	if filter := signedAccessFilter(r); filter != nil {
		if err := s.files.ValidateUploadCleanupFiltered(r.Context(), session, filter); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if session.State == "completed" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.files.AbortUpload(r.Context(), session.MountID, session.Destination, session.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.store.DeleteUploadSession(r.Context(), session.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.registry.Inc("jolt_uploads_aborted_total")
	w.WriteHeader(http.StatusNoContent)
}

// loadUploadSession fetches the session and checks it belongs to the mount in
// the route, so an upload ID from one mount cannot be replayed against another.
func (s *Server) loadUploadSession(w http.ResponseWriter, r *http.Request) (entities.UploadSession, bool) {
	return s.readUploadSession(w, r, false)
}

func (s *Server) readUploadSession(w http.ResponseWriter, r *http.Request, allowExpired bool) (entities.UploadSession, bool) {
	session, err := s.store.GetUploadSession(r.Context(), r.PathValue("uploadID"))
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "upload_not_found", "Upload não encontrado.", nil)
			return entities.UploadSession{}, false
		}
		s.fail(w, r, err)
		return entities.UploadSession{}, false
	}
	ingress, _ := r.Context().Value(ingressKey{}).(ingressUpload)
	if session.MountID != r.PathValue("mountID") || session.IngressID != ingress.id {
		writeError(w, r, http.StatusNotFound, "upload_not_found", "Upload não encontrado.", nil)
		return entities.UploadSession{}, false
	}
	if session.State == "rejected" {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cleanupErr := s.cleanupRejectedUpload(cleanupCtx, session)
		cancel()
		if cleanupErr != nil {
			s.fail(w, r, cleanupErr)
			return entities.UploadSession{}, false
		}
		writeError(w, r, http.StatusUnprocessableEntity, "upload_content_rejected", "O conteúdo enviado foi recusado.", nil)
		return entities.UploadSession{}, false
	}
	hidden, err := s.files.IsHiddenPath(r.Context(), session.MountID, session.Destination)
	if err != nil {
		s.fail(w, r, err)
		return entities.UploadSession{}, false
	}
	if hidden {
		writeError(w, r, http.StatusNotFound, "upload_not_found", "Upload não encontrado.", nil)
		return entities.UploadSession{}, false
	}
	if !allowExpired && !session.ExpiresAt.IsZero() && !time.Now().UTC().Before(session.ExpiresAt) {
		writeError(w, r, http.StatusGone, "upload_expired",
			"Este upload expirou. Inicie um novo envio.", nil)
		return entities.UploadSession{}, false
	}
	return session, true
}

// A persisted rejection must precede removing the partial: otherwise a crash
// could make a rejected upload look like a completed publication during recovery.
func (s *Server) cleanupRejectedUpload(ctx context.Context, session entities.UploadSession) error {
	if err := s.files.AbortUpload(ctx, session.MountID, session.Destination, session.ID); err != nil {
		return err
	}
	if err := s.store.DeleteUploadSession(ctx, session.ID); err != nil && !errors.Is(err, contracts.ErrNotFound) {
		return err
	}
	return nil
}

func (s *Server) cleanupRejectedUploads(ctx context.Context, mountID string) error {
	sessions, err := s.store.ListUploadSessions(ctx, mountID)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		if session.State != "rejected" {
			continue
		}
		unlock, err := filesystem.LockUploadSession(ctx, session.ID)
		if err != nil {
			return err
		}
		current, err := s.store.GetUploadSession(ctx, session.ID)
		if errors.Is(err, contracts.ErrNotFound) {
			err = nil
		} else if err == nil && current.State == "rejected" {
			err = s.cleanupRejectedUpload(ctx, current)
		}
		unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

// parseContentRange reads "bytes start-end/total". The end is informational:
// the node writes wherever start says and stops at the declared total, so a
// client that miscounts the end cannot create a hole.
func parseContentRange(value string, declaredSize int64) (int64, int64, error) {
	matches := contentRangePattern.FindStringSubmatch(strings.TrimSpace(value))
	if matches == nil {
		return 0, 0, errors.New("malformed Content-Range")
	}
	start, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	end, err := strconv.ParseInt(matches[2], 10, 64)
	if err != nil {
		return 0, 0, err
	}
	if end < start {
		return 0, 0, errors.New("Content-Range end precedes start")
	}
	if matches[3] != "*" {
		total, err := strconv.ParseInt(matches[3], 10, 64)
		if err != nil {
			return 0, 0, err
		}
		if total != declaredSize {
			return 0, 0, errors.New("Content-Range total does not match the session size")
		}
	}
	if start > declaredSize || end >= declaredSize && declaredSize > 0 && end != declaredSize-1 {
		return 0, 0, errors.New("Content-Range is outside the session size")
	}
	return start, end, nil
}

func newUploadID() string { return randomID("upl") }

// jobsCreateUpload describes the inline job that accounts for one chunk, so a
// resumable upload shows up in the job list and honours bandwidth limits like
// every other write.
func jobsCreateUpload(session entities.UploadSession) jobs.CreateRequest {
	return jobs.CreateRequest{
		Type: "upload", MountID: session.MountID, Destination: session.Destination,
		CorrelationID: session.CorrelationID, Overwrite: session.Overwrite,
	}
}

func isHexSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= '0' && character <= '9',
			character >= 'a' && character <= 'f':
		default:
			return false
		}
	}
	return true
}

func writeUploadReceipt(w http.ResponseWriter, session entities.UploadSession) {
	writeJSON(w, http.StatusCreated, map[string]any{"upload_id": session.ID, "destination_path": session.Destination, "size": session.Size, "checksum": session.Checksum, "state": session.State, "completed_at": session.CompletedAt})
}

func (s *Server) reauthorizeUploadSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	filter := signedAccessFilter(r)
	binding, ok := r.Context().Value(signedUploadIdentityKey{}).(signedauth.Binding)
	if !ok || filter == nil {
		writeError(w, r, http.StatusForbidden, "signed_context_required", "Esta operação exige autorização assinada.", nil)
		return
	}
	if err := s.files.ValidateUploadReauthorizationFiltered(r.Context(), session, filter); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.store.ReauthorizeUploadSession(r.Context(), session.ID, binding.ActorID, binding.CredentialID, binding.RequestID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) uploadLocked(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		unlock, err := filesystem.LockUploadSession(r.Context(), r.PathValue("uploadID"))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		defer unlock()
		next(w, r)
	}
}

func (s *Server) verifyUploadSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	if session.State == "completed" {
		writeError(w, r, http.StatusConflict, "upload_completed", "O upload já foi concluído.", nil)
		return
	}
	after, err := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	if r.URL.Query().Get("after") == "" {
		after, err = 0, nil
	}
	if err != nil {
		s.fail(w, r, filesystem.ErrInvalid)
		return
	}
	blocks, err := s.files.UploadBlocks(r.Context(), session, after, 16)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, blocks)
}
