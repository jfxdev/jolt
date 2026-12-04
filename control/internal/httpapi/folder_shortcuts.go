package httpapi

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jfxdev/jolt/control/internal/store"
)

type folderLocation struct {
	NodeID  string `json:"node_id"`
	MountID string `json:"mount_id"`
	Path    string `json:"path"`
}

func normalizeFolder(loc *folderLocation) bool {
	if !validPathIdentifier(loc.NodeID) || !validPathIdentifier(loc.MountID) {
		return false
	}
	path, err := normalizeTransferPath(loc.Path, true)
	loc.Path = path
	return err == nil
}

func (s *Server) folderPermission(r *http.Request, loc folderLocation, capability string) bool {
	node, err := s.evaluateAuthorization(r, "nodes/"+loc.NodeID, "list")
	if err != nil || !node.Allowed {
		return false
	}
	path := fileScope("nodes/"+loc.NodeID+"/files/mounts/"+loc.MountID, loc.Path)
	decision, err := s.evaluateAuthorization(r, path, capability)
	return path != "" && err == nil && decision.Allowed
}

func requireSession(w http.ResponseWriter, r *http.Request) bool {
	if currentActorType(r) == "user" {
		return true
	}
	writeError(w, r, http.StatusForbidden, "user_required", "Esta operação requer uma sessão de usuário.")
	return false
}

func (s *Server) listFolderShortcuts(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	items, err := s.store.FolderShortcuts(r.Context(), currentUser(r).ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	visible := items[:0]
	for _, item := range items {
		if s.folderPermission(r, folderLocation{item.NodeID, item.MountID, item.Path}, "list") {
			visible = append(visible, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": visible})
}

type folderShortcutInput struct {
	folderLocation
	Label string `json:"label"`
	Visit bool   `json:"visit"`
}

func readShortcut(w http.ResponseWriter, r *http.Request) (folderShortcutInput, bool) {
	var input folderShortcutInput
	if !decodeJSON(w, r, &input) {
		return input, false
	}
	input.Label = strings.TrimSpace(input.Label)
	if !normalizeFolder(&input.folderLocation) {
		writeError(w, r, http.StatusBadRequest, "invalid_folder", "Informe um node, mount e caminho válidos.")
		return input, false
	}
	if utf8.RuneCountInString(input.Label) > 160 {
		writeError(w, r, http.StatusBadRequest, "label_too_long", "Use até 160 caracteres no nome do favorito.")
		return input, false
	}
	return input, true
}

func (s *Server) putFolderShortcut(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	input, ok := readShortcut(w, r)
	if !ok {
		return
	}
	if !s.folderPermission(r, input.folderLocation, "list") {
		writeError(w, r, http.StatusForbidden, "permission_denied", "A policy atual não permite abrir a pasta.")
		return
	}
	if !input.Visit && input.Label == "" {
		writeError(w, r, http.StatusBadRequest, "label_required", "Informe o nome do favorito.")
		return
	}
	item := store.FolderShortcut{NodeID: input.NodeID, MountID: input.MountID, Path: input.Path, Label: input.Label, VisitedAt: time.Now().UTC().Format(store.FolderVisitTimeFormat)}
	if err := s.store.PutFolderShortcut(r.Context(), currentUser(r).ID, item, input.Visit); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteFolderShortcut(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	input, ok := readShortcut(w, r)
	if !ok {
		return
	}
	if err := s.store.UnpinFolderShortcut(r.Context(), currentUser(r).ID, store.FolderShortcut{NodeID: input.NodeID, MountID: input.MountID, Path: input.Path}); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
