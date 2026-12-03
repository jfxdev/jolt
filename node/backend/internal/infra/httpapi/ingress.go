package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jfxdev/jolt/backend/internal/signedauth"
)

type ingressKey struct{}
type ingressUpload struct {
	id        string
	expiresAt time.Time
}

func (s *Server) registerIngress(mux *http.ServeMux) {
	if s.jobs == nil {
		return
	}
	const resource = "/api/v1/ingress/{mountID}/{ingressID}/{uploadID}"
	mux.HandleFunc("PUT "+resource, s.ingress(true, s.createUploadSession))
	mux.HandleFunc("GET "+resource, s.ingress(false, s.uploadLocked(s.getUploadSession)))
	mux.HandleFunc("GET "+resource+"/verification", s.ingress(false, s.uploadLocked(s.verifyUploadSession)))
	mux.HandleFunc("PATCH "+resource, s.ingress(false, s.uploadLocked(s.appendUploadChunk)))
	mux.HandleFunc("DELETE "+resource, s.ingress(false, s.uploadLocked(s.abortUploadSession)))
	mux.HandleFunc("POST "+resource+"/seal", s.ingress(false, s.uploadLocked(s.sealIngress)))
	mux.HandleFunc("POST "+resource+"/publish", s.ingress(false, s.uploadLocked(s.publishIngress)))
}

func (s *Server) ingress(create bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, uploadID := r.PathValue("ingressID"), r.PathValue("uploadID")
		if !strings.HasPrefix(id, "req_") || !strings.HasPrefix(uploadID, "upl_") || !signedauth.ValidKeyID(id) || !signedauth.ValidKeyID(uploadID) {
			writeError(w, r, http.StatusBadRequest, "invalid_ingress", "Identificador de envio inválido.", nil)
			return
		}
		value := ingressUpload{id: id}
		if create {
			expiry, err := time.Parse(time.RFC3339, r.Header.Get("X-Jolt-Ingress-Expires"))
			now := time.Now()
			if err != nil || !expiry.After(now) || expiry.After(now.Add(7*24*time.Hour)) {
				writeError(w, r, http.StatusBadRequest, "invalid_ingress_expiry", "Prazo do envio inválido.", nil)
				return
			}
			value.expiresAt = expiry
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ingressKey{}, value)))
	}
}

func (s *Server) sealIngress(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	if session.State == "sealed" || session.State == "completed" || session.State == "publishing" {
		writeJSON(w, http.StatusOK, session)
		return
	}
	digest, err := s.files.PrepareUpload(r.Context(), session)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if session.Checksum != "" && session.Checksum != digest {
		writeError(w, r, http.StatusConflict, "checksum_mismatch", "O arquivo recebido não confere com o checksum declarado.", nil)
		return
	}
	session.State, session.Checksum, session.Offset, session.UpdatedAt = "sealed", digest, session.Size, time.Now().UTC()
	if err := s.store.UpdateUploadSession(r.Context(), session); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, session)
}

func (s *Server) publishIngress(w http.ResponseWriter, r *http.Request) {
	session, ok := s.loadUploadSession(w, r)
	if !ok {
		return
	}
	if session.State != "sealed" && session.State != "publishing" && session.State != "completed" {
		writeError(w, r, http.StatusConflict, "upload_not_sealed", "O envio deve ser finalizado antes de ser publicado.", nil)
		return
	}
	s.completeUploadSession(w, r)
}
