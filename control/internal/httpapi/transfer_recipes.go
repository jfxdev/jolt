package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jfxdev/jolt/control/internal/store"
)

func (s *Server) listTransferRecipes(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	items, err := s.store.TransferRecipes(r.Context(), currentUser(r).ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	visible := items[:0]
	for _, item := range items {
		var transfer logicalTransferRequest
		if json.Unmarshal(item.Request, &transfer) != nil {
			continue
		}
		dest := folderLocation{item.DestinationNodeID, transfer.Destination.MountID, transfer.Destination.Path}
		if !s.folderPermission(r, dest, "create") {
			continue
		}
		allowed := true
		for _, path := range transfer.Source.Paths {
			if !s.folderPermission(r, folderLocation{transfer.Source.NodeID, transfer.Source.MountID, path}, "read") {
				allowed = false
				break
			}
		}
		if allowed {
			visible = append(visible, item)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": visible})
}

func (s *Server) createTransferRecipe(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	var input store.TransferRecipe
	if !decodeJSON(w, r, &input) {
		return
	}
	input.Label = strings.TrimSpace(input.Label)
	var transfer logicalTransferRequest
	if input.Label == "" || len(input.Label) > 160 || !validPathIdentifier(input.DestinationNodeID) ||
		json.Unmarshal(input.Request, &transfer) != nil || (transfer.Operation != "" && transfer.Operation != "copy") || transfer.MovePlan != nil {
		writeError(w, r, http.StatusBadRequest, "invalid_recipe", "Informe um nome e uma cópia válida.")
		return
	}
	r, _ = s.armApprovalCollector(r)
	req := s.syntheticRequest(r, http.MethodPost, "/api/v1/nodes/"+input.DestinationNodeID+"/transfers/plan", input.Request, nil)
	req.SetPathValue("nodeID", input.DestinationNodeID)
	resolved, ok := s.resolveLogicalTransferRequest(w, req, "create")
	if !ok {
		return
	}
	input.Request, _ = json.Marshal(resolved.Request)
	input.ID = randomID("recipe")
	input.UserID = currentUser(r).ID
	input.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if err := s.store.CreateTransferRecipe(r.Context(), input); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, input)
}

func (s *Server) deleteTransferRecipe(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	if err := s.store.DeleteTransferRecipe(r.Context(), currentUser(r).ID, r.PathValue("recipeID")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
