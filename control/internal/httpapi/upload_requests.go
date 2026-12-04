package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jfxdev/jolt/control/internal/security"
	"github.com/jfxdev/jolt/control/internal/store"
)

const maxIngressChunk = 16 << 20
const maxIngressBytes = 10 << 30
const maxIngressFiles = 100

func (s *Server) ingressLock(id string) func() {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(id))
	lock := &s.ingressLocks[hash.Sum32()%uint32(len(s.ingressLocks))]
	lock.Lock()
	return lock.Unlock
}

func randomUploadKey() (string, error) {
	value := make([]byte, 32)
	_, err := rand.Read(value)
	return base64.RawURLEncoding.EncodeToString(value), err
}

func validUploadKey(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validIngressFilename(name string) bool {
	if name == "" || len(name) > 255 || !utf8.ValidString(name) || name == "." || name == ".." || strings.TrimSpace(name) != name || strings.ContainsAny(name, "/\\") {
		return false
	}
	return !strings.ContainsFunc(name, unicode.IsControl)
}

func (s *Server) uploadRequestsEnabled(w http.ResponseWriter, r *http.Request) bool {
	if s.config.UploadRequests {
		return true
	}
	writeError(w, r, http.StatusNotFound, "upload_requests_disabled", "Links de envio indisponíveis.")
	return false
}

func (s *Server) createUploadRequest(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) || !s.uploadRequestsEnabled(w, r) {
		return
	}
	var input struct {
		folderLocation
		Label          string `json:"label"`
		Review         *bool  `json:"review"`
		MaxBytes       int64  `json:"max_bytes"`
		MaxFiles       int    `json:"max_files"`
		ExpiresInHours int    `json:"expires_in_hours"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Label = strings.TrimSpace(input.Label)
	if input.MaxBytes == 0 {
		input.MaxBytes = 1 << 30
	}
	if input.MaxFiles == 0 {
		input.MaxFiles = 20
	}
	if input.ExpiresInHours == 0 {
		input.ExpiresInHours = 24
	}
	if !normalizeFolder(&input.folderLocation) || input.Label == "" || len(input.Label) > 160 ||
		input.MaxBytes < 1 || input.MaxBytes > maxIngressBytes || input.MaxFiles < 1 || input.MaxFiles > maxIngressFiles ||
		input.ExpiresInHours < 1 || input.ExpiresInHours > 168 {
		writeError(w, r, http.StatusBadRequest, "invalid_upload_request", "Informe pasta, nome, validade de até sete dias e cotas válidas.")
		return
	}
	if !s.folderPermission(r, input.folderLocation, "create") {
		writeError(w, r, http.StatusForbidden, "permission_denied", "A policy atual não permite criar arquivos nessa pasta.")
		return
	}
	node, err := s.store.GetNode(r.Context(), input.NodeID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	metadata, err := s.nodeMetadata(ctx, node)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "node_unavailable", "Não foi possível verificar o node de destino.")
		return
	}
	if !containsString(metadata.Capabilities, "staged_uploads_v1") {
		writeError(w, r, http.StatusConflict, "node_upgrade_required", "Atualize o node para receber arquivos por link.")
		return
	}
	var folder struct {
		Type string `json:"type"`
	}
	// A create-only subject can receive into a directory; verify its shape
	// without returning its metadata or any existing names.
	err = s.callNodeJSON(ctx, node, http.MethodGet, "/api/v1/mounts/"+input.MountID+"/files/metadata?path="+url.QueryEscape(input.Path), nil, &folder, r.Header.Get("X-Correlation-ID"))
	var mount struct {
		Enabled  bool   `json:"enabled"`
		Writable bool   `json:"writable"`
		Mode     string `json:"mode"`
	}
	mountErr := s.callNodeJSON(ctx, node, http.MethodGet, "/api/v1/mounts/"+input.MountID, nil, &mount, r.Header.Get("X-Correlation-ID"))
	if err != nil || folder.Type != "directory" || mountErr != nil || !mount.Enabled || mount.Mode != "read_write" || !mount.Writable {
		writeError(w, r, http.StatusConflict, "upload_target_unavailable", "A pasta de recebimento não está disponível para escrita.")
		return
	}
	token, err := randomUploadKey()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	link := store.UploadRequest{ID: randomID("req"), TokenHash: security.Digest(token), OwnerID: currentUser(r).ID, NodeID: input.NodeID, MountID: input.MountID, Path: input.Path,
		Label: input.Label, Review: input.Review == nil || *input.Review, MaxBytes: input.MaxBytes, MaxFiles: input.MaxFiles,
		ExpiresAt: time.Now().Add(time.Duration(input.ExpiresInHours) * time.Hour).Unix()}
	if err := s.store.SaveUploadRequest(r.Context(), link); err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.audit(r, "upload_request_create", "control-tower/upload-requests/"+link.ID, "allowed")
	writeJSON(w, http.StatusCreated, map[string]any{"request": link, "url": strings.TrimRight(s.config.PublicBaseURL, "/") + "/receive#" + token})
}

func (s *Server) listUploadRequests(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) || !s.uploadRequestsEnabled(w, r) {
		return
	}
	user := currentUser(r)
	owner := user.ID
	if user.Role == "admin" {
		owner = ""
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		var err error
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 || offset > int(^uint(0)>>1)-100 {
			writeError(w, r, http.StatusBadRequest, "invalid_offset", "Página de links inválida.")
			return
		}
	}
	const pageSize = 100
	items, err := s.store.UploadRequests(r.Context(), owner, time.Now().Unix(), offset, pageSize+1)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next := 0
	if len(items) > pageSize {
		items, next = items[:pageSize], offset+pageSize
	}
	visible := items[:0]
	for _, item := range items {
		if s.folderPermission(r, folderLocation{item.NodeID, item.MountID, item.Path}, "create") {
			visible = append(visible, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": visible, "next_offset": next})
}

func (s *Server) managedUploadLink(w http.ResponseWriter, r *http.Request) (store.UploadRequest, bool) {
	if !requireSession(w, r) || !s.uploadRequestsEnabled(w, r) {
		return store.UploadRequest{}, false
	}
	link, err := s.store.UploadRequest(r.Context(), r.PathValue("requestID"))
	user := currentUser(r)
	if errors.Is(err, store.ErrNotFound) || err == nil && link.OwnerID != user.ID && user.Role != "admin" {
		writeError(w, r, http.StatusNotFound, "upload_request_not_found", "Link de envio não encontrado.")
		return store.UploadRequest{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.UploadRequest{}, false
	}
	return link, true
}

func (s *Server) revokeUploadRequest(w http.ResponseWriter, r *http.Request) {
	link, ok := s.managedUploadLink(w, r)
	if !ok {
		return
	}
	unlock := s.ingressLock(link.ID)
	defer unlock()
	if err := s.store.RevokeUploadRequest(r.Context(), link.ID, time.Now().Unix()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(r, "upload_request_revoke", "control-tower/upload-requests/"+link.ID, "allowed")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listUploadBatches(w http.ResponseWriter, r *http.Request) {
	link, ok := s.managedUploadLink(w, r)
	if !ok {
		return
	}
	if !s.folderPermission(r, folderLocation{link.NodeID, link.MountID, link.Path}, "create") {
		writeError(w, r, http.StatusForbidden, "permission_denied", "A policy atual não permite revisar envios desta pasta.")
		return
	}
	items, err := s.store.UploadBatches(r.Context(), link.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for index := range items {
		items[index] = s.visibleUploadBatch(r, link, items[index])
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) visibleUploadBatch(r *http.Request, link store.UploadRequest, batch store.UploadRequestBatch) store.UploadRequestBatch {
	visible := make([]store.UploadRequestFile, 0, len(batch.Files))
	for _, file := range batch.Files {
		if s.ingressPermission(r, link, file.Name, false) {
			visible = append(visible, file)
		}
	}
	batch.Files = visible
	return batch
}

func (s *Server) publicIngressLink(w http.ResponseWriter, r *http.Request, write bool) (store.UploadRequest, func(), bool) {
	noUnlock := func() {}
	w.Header().Set("Cache-Control", "no-store")
	if !s.uploadRequestsEnabled(w, r) {
		return store.UploadRequest{}, noUnlock, false
	}
	token, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !hasBearer || !validUploadKey(token) {
		writeError(w, r, http.StatusNotFound, "upload_request_not_found", "Link de envio indisponível.")
		return store.UploadRequest{}, noUnlock, false
	}
	digest := security.Digest(token)
	link, err := s.store.UploadRequestByToken(r.Context(), digest)
	unlock := noUnlock
	if err == nil && write {
		unlock = s.ingressLock(link.ID)
		link, err = s.store.UploadRequestByToken(r.Context(), digest)
	}
	if err != nil || link.RevokedAt != 0 || time.Now().Unix() >= link.ExpiresAt {
		unlock()
		writeError(w, r, http.StatusNotFound, "upload_request_not_found", "Link de envio indisponível.")
		return store.UploadRequest{}, noUnlock, false
	}
	return link, unlock, true
}

func (s *Server) ingressOwner(r *http.Request, link store.UploadRequest) (*http.Request, bool) {
	owner, err := s.store.GetUser(r.Context(), link.OwnerID)
	if err != nil || !owner.Enabled {
		return r, false
	}
	ctx := context.WithValue(r.Context(), userKey, owner)
	ctx = context.WithValue(ctx, actorTypeKey, "user")
	req := r.WithContext(ctx)
	return req, s.folderPermission(req, folderLocation{link.NodeID, link.MountID, link.Path}, "create")
}

func (s *Server) ingressPermission(r *http.Request, link store.UploadRequest, name string, mayRequireReview bool) bool {
	if !validIngressFilename(name) {
		return false
	}
	fileScope := fileScope("nodes/"+link.NodeID+"/files/mounts/"+link.MountID, path.Join(link.Path, name))
	decision, err := s.evaluateAuthorization(withEntryType(r, "file"), fileScope, "create")
	return fileScope != "" && err == nil && (decision.Allowed || mayRequireReview && decision.NeedsApproval && !decision.Denied)
}

func (s *Server) publicUploadRequest(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, false)
	defer unlock()
	if !ok {
		return
	}
	if _, allowed := s.ingressOwner(r, link); !allowed {
		writeError(w, r, http.StatusNotFound, "upload_request_not_found", "Link de envio indisponível.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"label": link.Label, "review": link.Review, "max_bytes": link.MaxBytes, "max_files": link.MaxFiles, "expires_at": link.ExpiresAt})
}

func (s *Server) openUploadBatch(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, true)
	defer unlock()
	if !ok {
		return
	}
	owner, valid := s.ingressOwner(r, link)
	key := r.Header.Get("X-Jolt-Batch-Key")
	if !valid || !validUploadKey(key) {
		writeError(w, r, http.StatusForbidden, "upload_not_allowed", "A sessão de envio está indisponível.")
		return
	}
	var input struct {
		Files []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"files"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if len(input.Files) == 0 || len(input.Files) > link.MaxFiles {
		writeError(w, r, http.StatusBadRequest, "invalid_upload_batch", "Selecione uma quantidade válida de arquivos.")
		return
	}
	batch := store.UploadRequestBatch{ID: randomID("batch"), RequestID: link.ID, KeyHash: security.Digest(key), State: "uploading", CreatedAt: time.Now().Unix()}
	seen := map[string]bool{}
	for _, file := range input.Files {
		nameKey := strings.ToLower(file.Name)
		if !validIngressFilename(file.Name) || file.Size < 0 || file.Size > link.MaxBytes || seen[nameKey] {
			writeError(w, r, http.StatusBadRequest, "invalid_upload_file", "Nomes repetidos, caminhos e tamanhos inválidos são recusados.")
			return
		}
		if !s.ingressPermission(owner, link, file.Name, link.Review) {
			writeError(w, r, http.StatusForbidden, "upload_not_allowed", "A policy atual bloqueia um dos arquivos.")
			return
		}
		seen[nameKey] = true
		batch.Files = append(batch.Files, store.UploadRequestFile{ID: randomID("upl"), BatchID: batch.ID, Name: file.Name, Size: file.Size, State: "reserved"})
	}
	result, err := s.store.CreateUploadBatch(r.Context(), link, batch)
	switch {
	case errors.Is(err, store.ErrUploadRequestQuota):
		writeError(w, r, http.StatusRequestEntityTooLarge, "upload_quota", "A cota deste link foi atingida.")
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, "upload_batch_changed", "Selecione os arquivos originais para retomar este lote.")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "upload_request_not_found", "Link de envio indisponível.")
	case err != nil:
		s.fail(w, r, err)
	default:
		writeJSON(w, http.StatusCreated, result)
	}
}

func (s *Server) publicBatch(w http.ResponseWriter, r *http.Request, link store.UploadRequest) (store.UploadRequestBatch, bool) {
	key := r.Header.Get("X-Jolt-Batch-Key")
	batch, err := s.store.UploadBatch(r.Context(), r.PathValue("batchID"), link.ID)
	if err != nil || !validUploadKey(key) || subtle.ConstantTimeCompare([]byte(batch.KeyHash), []byte(security.Digest(key))) != 1 {
		writeError(w, r, http.StatusNotFound, "upload_batch_not_found", "Lote de envio não encontrado.")
		return batch, false
	}
	return batch, true
}

func (s *Server) publicUploadBatch(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, false)
	defer unlock()
	if !ok {
		return
	}
	if _, valid := s.ingressOwner(r, link); !valid {
		writeError(w, r, http.StatusForbidden, "upload_not_allowed", "A sessão de envio está indisponível.")
		return
	}
	if batch, ok := s.publicBatch(w, r, link); ok {
		writeJSON(w, http.StatusOK, batch)
	}
}

func ingressNodePath(link store.UploadRequest, fileID string) string {
	return "/api/v1/ingress/" + link.MountID + "/" + link.ID + "/" + fileID
}

func (s *Server) writableIngressFile(w http.ResponseWriter, r *http.Request, link store.UploadRequest) (store.UploadRequestFile, store.Node, bool) {
	var file store.UploadRequestFile
	batch, ok := s.publicBatch(w, r, link)
	if !ok {
		return file, store.Node{}, false
	}
	owner, valid := s.ingressOwner(r, link)
	for _, item := range batch.Files {
		if item.ID == r.PathValue("fileID") {
			file = item
			break
		}
	}
	if file.ID == "" || batch.State != "uploading" || !valid || !s.ingressPermission(owner, link, file.Name, link.Review) {
		writeError(w, r, http.StatusConflict, "upload_not_writable", "O arquivo não está disponível para envio.")
		return file, store.Node{}, false
	}
	node, err := s.store.GetNode(r.Context(), link.NodeID)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "node_unavailable", "O node de destino está indisponível.")
		return file, store.Node{}, false
	}
	return file, node, true
}

type ingressNodeSession struct {
	Offset    int64  `json:"offset"`
	ChunkSize int64  `json:"chunk_size"`
	Checksum  string `json:"checksum"`
	State     string `json:"state"`
}

func (s *Server) openBatchFile(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, true)
	defer unlock()
	if !ok {
		return
	}
	file, node, ok := s.writableIngressFile(w, r, link)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	resource := ingressNodePath(link, file.ID)
	var response ingressNodeSession
	body := map[string]any{"path": path.Join(link.Path, file.Name), "size": file.Size, "chunk_size": maxIngressChunk}
	expiry := time.Unix(link.ExpiresAt, 0).UTC().Format(time.RFC3339)
	err := s.callNodeJSONWithHeaders(ctx, node, http.MethodPut, resource, body, &response, r.Header.Get("X-Correlation-ID"), http.Header{"X-Jolt-Ingress-Expires": []string{expiry}})
	if err == nil {
		err = s.callNodeJSON(ctx, node, http.MethodGet, resource, nil, &response, r.Header.Get("X-Correlation-ID"))
	}
	if err != nil {
		writeIngressNodeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) verifyBatchFile(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, true)
	defer unlock()
	if !ok {
		return
	}
	file, node, ok := s.writableIngressFile(w, r, link)
	if !ok {
		return
	}
	query := url.Values{"after": {r.URL.Query().Get("after")}}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var result json.RawMessage
	err := s.callNodeJSON(ctx, node, http.MethodGet, ingressNodePath(link, file.ID)+"/verification?"+query.Encode(), nil, &result, r.Header.Get("X-Correlation-ID"))
	if err != nil {
		writeIngressNodeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) appendBatchFile(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, true)
	defer unlock()
	if !ok {
		return
	}
	file, node, ok := s.writableIngressFile(w, r, link)
	if !ok {
		return
	}
	if r.ContentLength < 1 || r.ContentLength > maxIngressChunk {
		writeError(w, r, http.StatusRequestEntityTooLarge, "invalid_chunk_size", "O chunk excede o limite de envio.")
		return
	}
	token, err := security.Decrypt(s.config.EncryptionKey, node.TokenEncrypted)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deadline := time.Now().Add(90 * time.Second)
	if expiry := time.Unix(link.ExpiresAt, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	body := http.MaxBytesReader(w, r.Body, maxIngressChunk)
	proxy, err := http.NewRequestWithContext(ctx, http.MethodPatch, node.Endpoint+ingressNodePath(link, file.ID), body)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	proxy.ContentLength = r.ContentLength
	proxy.Header.Set("Authorization", "Bearer "+token)
	proxy.Header.Set("Content-Type", "application/octet-stream")
	proxy.Header.Set("Content-Range", r.Header.Get("Content-Range"))
	proxy.Header.Set("X-Correlation-ID", r.Header.Get("X-Correlation-ID"))
	answer, err := s.client.Do(proxy)
	if err != nil {
		writeIngressNodeError(w, r, err)
		return
	}
	defer answer.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(answer.Body, 32<<10))
	if offset := answer.Header.Get("X-Jolt-Upload-Offset"); offset != "" {
		w.Header().Set("X-Jolt-Upload-Offset", offset)
	}
	if answer.StatusCode != http.StatusOK {
		writeIngressNodeError(w, r, &nodeAPIError{StatusCode: answer.StatusCode})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeIngressNodeError(w http.ResponseWriter, r *http.Request, err error) {
	var nodeError *nodeAPIError
	if errors.As(err, &nodeError) && nodeError.StatusCode >= 400 && nodeError.StatusCode < 500 {
		writeError(w, r, nodeError.StatusCode, "upload_recipient_rejected", "O node não aceitou esta etapa do envio. Confira o arquivo, a cota e o estado da pasta.")
		return
	}
	writeError(w, r, http.StatusBadGateway, "node_unavailable", "O node de destino está indisponível. Tente novamente.")
}

func (s *Server) submitUploadBatch(w http.ResponseWriter, r *http.Request) {
	link, unlock, ok := s.publicIngressLink(w, r, true)
	defer unlock()
	if !ok {
		return
	}
	owner, valid := s.ingressOwner(r, link)
	if !valid {
		writeError(w, r, http.StatusForbidden, "upload_not_allowed", "A sessão de envio está indisponível.")
		return
	}
	batch, ok := s.publicBatch(w, r, link)
	if !ok {
		return
	}
	if batch.State == "pending_review" || batch.State == "published" || batch.State == "partially_published" || batch.State == "rejected" ||
		(batch.State == "publishing" && link.Review) {
		writeJSON(w, http.StatusOK, batch)
		return
	}
	node, err := s.store.GetNode(r.Context(), link.NodeID)
	if err != nil {
		writeIngressNodeError(w, r, err)
		return
	}
	for index := range batch.Files {
		file := &batch.Files[index]
		if !s.ingressPermission(owner, link, file.Name, link.Review) {
			writeError(w, r, http.StatusForbidden, "upload_not_allowed", "A policy atual bloqueia um arquivo.")
			return
		}
		if file.State != "reserved" {
			continue
		}
		var result ingressNodeSession
		err := s.callNodeJSON(r.Context(), node, http.MethodPost, ingressNodePath(link, file.ID)+"/seal", nil, &result, r.Header.Get("X-Correlation-ID"))
		if err != nil {
			writeIngressNodeError(w, r, err)
			return
		}
		file.State, file.Checksum = "sealed", result.Checksum
		if err := s.store.UpdateUploadRequestFile(r.Context(), *file); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if link.Review {
		if err := s.store.UpdateUploadBatch(r.Context(), batch.ID, "pending_review"); err != nil {
			s.fail(w, r, err)
			return
		}
		batch.State = "pending_review"
		s.registry.Inc("jolt_control_upload_request_batches_total", batch.State)
		s.recordOperationAlert(r.Context(), "upload_review_pending", link.NodeID, "", link.ID, batch.ID, time.Now())
		s.store.AuditActor(r.Context(), "", "public", "upload_request_submit", "control-tower/upload-requests/"+link.ID, "allowed", r.Header.Get("X-Correlation-ID"))
		writeJSON(w, http.StatusOK, batch)
		return
	}
	s.publishUploadBatch(w, r, owner, node, link, batch, false)
}

func (s *Server) reviewUploadBatch(w http.ResponseWriter, r *http.Request) {
	link, ok := s.managedUploadLink(w, r)
	if !ok {
		return
	}
	unlock := s.ingressLock(link.ID)
	defer unlock()
	link, ok = s.managedUploadLink(w, r)
	if !ok {
		return
	}
	if !s.folderPermission(r, folderLocation{link.NodeID, link.MountID, link.Path}, "create") {
		writeError(w, r, http.StatusForbidden, "permission_denied", "A policy atual não permite revisar envios desta pasta.")
		return
	}
	if link.RevokedAt != 0 || time.Now().Unix() >= link.ExpiresAt {
		writeError(w, r, http.StatusGone, "upload_request_expired", "O link de envio expirou ou foi revogado.")
		return
	}
	var input struct {
		Action string `json:"action"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	batch, err := s.store.UploadBatch(r.Context(), r.PathValue("batchID"), link.ID)
	if err != nil {
		writeError(w, r, http.StatusNotFound, "upload_batch_not_found", "Lote de envio não encontrado.")
		return
	}
	if batch.State == "published" || batch.State == "partially_published" || batch.State == "rejected" {
		writeJSON(w, http.StatusOK, s.visibleUploadBatch(r, link, batch))
		return
	}
	if batch.State != "pending_review" && batch.State != "publishing" {
		writeError(w, r, http.StatusConflict, "upload_not_submitted", "O lote ainda não foi enviado para revisão.")
		return
	}
	switch input.Action {
	case "reject":
		if batch.State == "publishing" {
			writeError(w, r, http.StatusConflict, "publication_started", "A publicação já foi iniciada. Retome para concluir o lote.")
			return
		}
		if err := s.store.UpdateUploadBatch(r.Context(), batch.ID, "rejected"); err != nil {
			s.fail(w, r, err)
			return
		}
		batch.State = "rejected"
		s.audit(r, "upload_request_reject", "control-tower/upload-requests/"+link.ID, "allowed")
		writeJSON(w, http.StatusOK, s.visibleUploadBatch(r, link, batch))
	case "approve":
		node, err := s.store.GetNode(r.Context(), link.NodeID)
		if err != nil {
			writeIngressNodeError(w, r, err)
			return
		}
		s.publishUploadBatch(w, r, r, node, link, batch, true)
	default:
		writeError(w, r, http.StatusBadRequest, "invalid_upload_action", "Escolha aprovar ou rejeitar o lote.")
	}
}

func (s *Server) reconcileIngressFile(ctx context.Context, node store.Node, link store.UploadRequest, file *store.UploadRequestFile, correlationID string) error {
	var outcome ingressNodeSession
	err := s.callNodeJSON(ctx, node, http.MethodGet, ingressNodePath(link, file.ID)+"/publication", nil, &outcome, correlationID)
	if err != nil {
		var nodeError *nodeAPIError
		if errors.As(err, &nodeError) && nodeError.Code == "upload_content_rejected" {
			file.State, file.Reason = "rejected", "destination_or_content_rejected"
			return nil
		}
		return err
	}
	switch outcome.State {
	case "completed":
		if outcome.Checksum == "" || outcome.Checksum != file.Checksum {
			return errors.New("ingress publication checksum does not match the sealed upload")
		}
		file.State, file.Reason = "published", ""
	case "unpublished":
		file.State = "sealed"
	default:
		return errors.New("unknown ingress publication state")
	}
	return nil
}

func (s *Server) publishUploadBatch(w http.ResponseWriter, r, reviewer *http.Request, node store.Node, link store.UploadRequest, batch store.UploadRequestBatch, managed bool) {
	owner, valid := s.ingressOwner(r, link)
	if !valid {
		writeError(w, r, http.StatusForbidden, "upload_not_allowed", "O titular do link perdeu acesso à pasta.")
		return
	}
	if err := s.store.UpdateUploadBatch(r.Context(), batch.ID, "publishing"); err != nil {
		s.fail(w, r, err)
		return
	}
	published, rejected := 0, 0
	correlationID := r.Header.Get("X-Correlation-ID")
	for index := range batch.Files {
		file := &batch.Files[index]
		if file.State == "publishing" {
			if err := s.reconcileIngressFile(r.Context(), node, link, file, correlationID); err != nil {
				writeIngressNodeError(w, r, err)
				return
			}
			if err := s.store.UpdateUploadRequestFile(r.Context(), *file); err != nil {
				s.fail(w, r, err)
				return
			}
		}
		switch file.State {
		case "published":
			published++
			continue
		case "rejected":
			rejected++
			continue
		}
		if time.Now().Unix() >= link.ExpiresAt {
			writeError(w, r, http.StatusGone, "upload_request_expired", "O link expirou durante a publicação.")
			return
		}
		if !s.ingressPermission(owner, link, file.Name, link.Review) || !s.ingressPermission(reviewer, link, file.Name, false) {
			file.State, file.Reason = "rejected", "permission_denied"
		} else {
			file.State = "publishing"
			if err := s.store.UpdateUploadRequestFile(r.Context(), *file); err != nil {
				s.fail(w, r, err)
				return
			}
			var result ingressNodeSession
			err := s.callNodeJSON(r.Context(), node, http.MethodPost, ingressNodePath(link, file.ID)+"/publish", nil, &result, correlationID)
			if err == nil {
				if result.State != "completed" || result.Checksum == "" || result.Checksum != file.Checksum {
					writeIngressNodeError(w, r, errors.New("invalid ingress publication receipt"))
					return
				}
				file.State, file.Reason = "published", ""
			} else {
				var nodeError *nodeAPIError
				if !errors.As(err, &nodeError) || (nodeError.Code != "conflict" && nodeError.Code != "upload_content_rejected") {
					writeIngressNodeError(w, r, err)
					return
				}
				file.State, file.Reason = "rejected", "destination_or_content_rejected"
			}
		}
		if err := s.store.UpdateUploadRequestFile(r.Context(), *file); err != nil {
			s.fail(w, r, err)
			return
		}
		if file.State == "published" {
			published++
		} else {
			rejected++
		}
	}
	batch.State = "published"
	if rejected > 0 {
		batch.State = "partially_published"
	}
	if published == 0 {
		batch.State = "rejected"
	}
	if err := s.store.UpdateUploadBatch(r.Context(), batch.ID, batch.State); err != nil {
		s.fail(w, r, err)
		return
	}
	s.audit(reviewer, "upload_request_publish", "control-tower/upload-requests/"+link.ID, batch.State)
	s.registry.Inc("jolt_control_upload_request_batches_total", batch.State)
	if managed {
		batch = s.visibleUploadBatch(reviewer, link, batch)
	}
	writeJSON(w, http.StatusOK, batch)
}

func (s *Server) runUploadRequestCleanup(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		s.cleanupUploadRequests(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) cleanupUploadRequests(ctx context.Context) {
	if bytes, err := s.store.UploadRequestReservedBytes(ctx); err == nil {
		s.registry.SetGauge("jolt_control_upload_requests_reserved_bytes", bytes)
	}
	now := time.Now()
	items, err := s.store.UploadCleanup(ctx, now.Unix())
	if err != nil {
		s.log.Warn("list staged uploads for cleanup", "error", err)
		return
	}
	runFileQueries(len(items), func(index int) {
		item := items[index]
		unlock := s.ingressLock(item.RequestID)
		defer unlock()
		retryAt := int64(0)
		if err := s.cleanupUploadFile(ctx, item); err != nil {
			retryAt = time.Now().Add(5 * time.Minute).Unix()
		}
		if err := s.store.RecordUploadCleanup(ctx, item.FileID, retryAt); err != nil && ctx.Err() == nil {
			s.log.Warn("record staged upload cleanup", "error", err)
		}
	})
	if err := s.store.FinalizeExpiredUploadBatches(ctx, time.Now().Unix()); err != nil && ctx.Err() == nil {
		s.log.Warn("finalize expired upload batches", "error", err)
	}
}

func (s *Server) cleanupUploadFile(ctx context.Context, item store.UploadCleanupItem) error {
	batch, err := s.store.UploadBatch(ctx, item.BatchID, item.RequestID)
	if err != nil {
		return err
	}
	var file store.UploadRequestFile
	for _, current := range batch.Files {
		if current.ID == item.FileID {
			file = current
			break
		}
	}
	if file.ID == "" {
		return store.ErrNotFound
	}
	if file.Cleaned {
		return nil
	}
	link := store.UploadRequest{ID: item.RequestID, MountID: item.MountID}
	node, nodeErr := s.store.GetNode(ctx, item.NodeID)
	if nodeErr != nil {
		if errors.Is(nodeErr, store.ErrNotFound) {
			switch file.State {
			case "publishing":
				file.State, file.Reason = "unconfirmed", "node_removed"
			case "reserved", "sealed":
				file.State, file.Reason = "rejected", "link_inactive"
			}
			if err := s.store.UpdateUploadRequestFile(ctx, file); err != nil {
				return err
			}
		}
		return nodeErr
	}
	remote, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if file.State == "publishing" || file.State == "unconfirmed" {
		if err := s.reconcileIngressFile(remote, node, link, &file, item.BatchID); err != nil {
			return err
		}
	}
	if file.State != "published" && file.State != "rejected" {
		file.State, file.Reason = "rejected", "link_inactive"
	}
	if err := s.store.UpdateUploadRequestFile(ctx, file); err != nil {
		return err
	}
	err = s.callNodeJSON(remote, node, http.MethodDelete, ingressNodePath(link, file.ID), nil, nil, item.BatchID)
	var nodeError *nodeAPIError
	if errors.As(err, &nodeError) && (nodeError.Code == "upload_not_found" || nodeError.Code == "upload_content_rejected") {
		return nil
	}
	return err
}
