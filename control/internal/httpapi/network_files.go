package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const fileQueryLimit = 500
const fileScopeLimit = 24

type fileQueryEntry struct {
	Name       string    `json:"name"`
	Path       string    `json:"path"`
	Type       string    `json:"type"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	Blocked    bool      `json:"blocked,omitempty"`
}

type fileQueryResult struct {
	folderLocation
	State           string           `json:"state"`
	Entries         []fileQueryEntry `json:"entries"`
	Scanned         int              `json:"scanned"`
	Truncated       bool             `json:"truncated"`
	TruncatedReason string           `json:"truncated_reason,omitempty"`
}

func runFileQueries(count int, work func(int)) {
	runBoundedQueries(count, 4, work)
}

func runBoundedQueries(count, workers int, work func(int)) {
	queue := make(chan int, count)
	for index := range count {
		queue <- index
	}
	close(queue)
	var group sync.WaitGroup
	for range min(count, workers) {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range queue {
				work(index)
			}
		}()
	}
	group.Wait()
}

type boundedCapture struct {
	captureWriter
	overflow bool
}

func (w *boundedCapture) Write(data []byte) (int, error) {
	if len(data)+w.body.Len() > 1<<20 {
		w.overflow = true
		return 0, errors.New("node response exceeds collection limit")
	}
	w.WriteHeader(http.StatusOK)
	return w.body.Write(data)
}

func (s *Server) collectNodeResource(r *http.Request, nodeID, resource string, query url.Values, output any) (http.Header, int) {
	request := s.syntheticRequest(r, http.MethodGet, "/api/v1/nodes/"+nodeID+"/"+resource, nil, nil)
	request.SetPathValue("nodeID", nodeID)
	request.SetPathValue("resource", resource)
	request.URL.RawQuery = query.Encode()
	request.RequestURI = request.URL.RequestURI()
	response := &boundedCapture{captureWriter: captureWriter{header: make(http.Header)}}
	s.proxyNode(response, request)
	if response.overflow {
		return response.header, http.StatusBadGateway
	}
	if response.status != http.StatusOK {
		return response.header, response.status
	}
	if json.Unmarshal(response.body.Bytes(), output) != nil {
		return response.header, http.StatusBadGateway
	}
	return response.header, http.StatusOK
}

func fileCollectionState(status int) string {
	switch status {
	case http.StatusForbidden, http.StatusUnauthorized:
		return "restricted"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "unsupported"
	case http.StatusOK:
		return "ok"
	default:
		return "unavailable"
	}
}

func (s *Server) queryFolder(r *http.Request, location folderLocation, query url.Values, limit int, manifest bool) fileQueryResult {
	result := fileQueryResult{folderLocation: location, State: "restricted", Entries: []fileQueryEntry{}}
	if !s.folderPermission(r, location, "list") {
		return result
	}
	params := url.Values{}
	for key, value := range query {
		params[key] = value
	}
	params.Set("path", location.Path)
	params.Set("limit", strconv.Itoa(limit))
	params.Set("scan_limit", "12000")
	if manifest {
		params.Set("manifest", "1")
	}
	resource := "mounts/" + location.MountID + "/files/search"
	headers, status := s.collectNodeResource(r, location.NodeID, resource, params, &result)
	result.State = fileCollectionState(status)
	if status == http.StatusOK && manifest && headers.Get("X-Jolt-Folder-Manifest") != "1" {
		result.State = "unsupported"
	}
	if result.State != "ok" {
		result.Entries = []fileQueryEntry{}
	}
	return result
}

type fileSearchInput struct {
	Scopes         []folderLocation `json:"scopes"`
	NodeIDs        []string         `json:"node_ids"`
	All            bool             `json:"all"`
	Query          string           `json:"query"`
	Type           string           `json:"type"`
	Extensions     []string         `json:"extensions"`
	MinSize        int64            `json:"min_size"`
	MaxSize        int64            `json:"max_size"`
	ModifiedAfter  time.Time        `json:"modified_after"`
	ModifiedBefore time.Time        `json:"modified_before"`
}

func (input fileSearchInput) params() (url.Values, bool) {
	values := url.Values{}
	if input.Type != "" && input.Type != "file" && input.Type != "directory" ||
		len(input.Query) > 255 || len(input.Extensions) > 24 || input.MinSize < 0 || input.MaxSize < 0 ||
		input.MaxSize > 0 && input.MaxSize < input.MinSize ||
		!input.ModifiedAfter.IsZero() && !input.ModifiedBefore.IsZero() && input.ModifiedBefore.Before(input.ModifiedAfter) {
		return nil, false
	}
	if query := strings.TrimSpace(input.Query); query != "" {
		values.Set("query", query)
	}
	if input.Type != "" {
		values.Set("type", input.Type)
	}
	for _, extension := range input.Extensions {
		extension = strings.TrimPrefix(strings.TrimSpace(extension), ".")
		if extension == "" || len(extension) > 32 || strings.ContainsAny(extension, ",/\\") {
			return nil, false
		}
		values.Add("extensions", extension)
	}
	if len(values["extensions"]) > 0 {
		values.Set("extensions", strings.Join(values["extensions"], ","))
	}
	if input.MinSize > 0 {
		values.Set("min_size", strconv.FormatInt(input.MinSize, 10))
	}
	if input.MaxSize > 0 {
		values.Set("max_size", strconv.FormatInt(input.MaxSize, 10))
	}
	if !input.ModifiedAfter.IsZero() {
		values.Set("modified_after", input.ModifiedAfter.Format(time.RFC3339Nano))
	}
	if !input.ModifiedBefore.IsZero() {
		values.Set("modified_before", input.ModifiedBefore.Format(time.RFC3339Nano))
	}
	return values, len(values) > 0
}

func (s *Server) searchNetworkFiles(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	var input fileSearchInput
	if !decodeJSON(w, r, &input) {
		return
	}
	query, valid := input.params()
	if !valid || len(input.Scopes) > fileScopeLimit || len(input.NodeIDs) > fileScopeLimit ||
		(len(input.Scopes) == 0 && len(input.NodeIDs) == 0 && !input.All) {
		writeError(w, r, http.StatusBadRequest, "invalid_search", "Informe um escopo e ao menos um filtro válido.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	scopes := make([]folderLocation, 0, fileScopeLimit)
	seen := map[folderLocation]bool{}
	scopeLimited := false
	add := func(scope folderLocation) {
		if !seen[scope] {
			if len(scopes) == fileScopeLimit {
				scopeLimited = true
				return
			}
			seen[scope] = true
			scopes = append(scopes, scope)
		}
	}
	for _, scope := range input.Scopes {
		if !normalizeFolder(&scope) {
			writeError(w, r, http.StatusBadRequest, "invalid_scope", "O escopo contém um caminho inválido.")
			return
		}
		add(scope)
	}
	issues := make([]fileQueryResult, 0)
	if input.All || len(input.NodeIDs) > 0 {
		nodes, err := s.store.ListNodes(ctx)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		selected := map[string]bool{}
		for _, id := range input.NodeIDs {
			selected[id] = true
		}
		nodeIDs := make([]string, 0)
		for _, node := range nodes {
			if !input.All && !selected[node.ID] {
				continue
			}
			decision, err := s.evaluateAuthorization(r, "nodes/"+node.ID, "list")
			if err != nil || !decision.Allowed {
				continue
			}
			if len(nodeIDs) == fileScopeLimit {
				scopeLimited = true
				break
			}
			nodeIDs = append(nodeIDs, node.ID)
		}
		type mountList struct {
			Items []struct {
				ID      string `json:"mount_id"`
				Enabled bool   `json:"enabled"`
			} `json:"items"`
		}
		mounts := make([]mountList, len(nodeIDs))
		statuses := make([]int, len(nodeIDs))
		runFileQueries(len(nodeIDs), func(index int) {
			_, statuses[index] = s.collectNodeResource(r, nodeIDs[index], "mounts", nil, &mounts[index])
		})
		for index, nodeID := range nodeIDs {
			if statuses[index] != http.StatusOK {
				issues = append(issues, fileQueryResult{folderLocation: folderLocation{NodeID: nodeID}, State: fileCollectionState(statuses[index]), Entries: []fileQueryEntry{}})
			}
			for _, mount := range mounts[index].Items {
				scope := folderLocation{NodeID: nodeID, MountID: mount.ID}
				if mount.Enabled && normalizeFolder(&scope) && s.folderPermission(r, scope, "list") {
					add(scope)
				}
			}
		}
	}
	results := make([]fileQueryResult, len(scopes))
	runFileQueries(len(scopes), func(index int) {
		results[index] = s.queryFolder(r, scopes[index], query, max(1, fileQueryLimit/len(scopes)), false)
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": append(results, issues...), "scope_limited": scopeLimited})
}

type folderComparisonRow struct {
	Path  string          `json:"path"`
	Left  *fileQueryEntry `json:"left,omitempty"`
	Right *fileQueryEntry `json:"right,omitempty"`
	State string          `json:"state"`
}

func compareFileRows(left, right fileQueryResult) []folderComparisonRow {
	rows := map[string]*folderComparisonRow{}
	blocked := map[string]bool{}
	for _, entry := range left.Entries {
		if entry.Blocked {
			blocked[entry.Path] = true
			continue
		}
		rows[entry.Path] = &folderComparisonRow{Path: entry.Path, Left: &entry}
	}
	for _, entry := range right.Entries {
		if entry.Blocked {
			blocked[entry.Path] = true
			continue
		}
		row := rows[entry.Path]
		if row == nil {
			row = &folderComparisonRow{Path: entry.Path}
			rows[entry.Path] = row
		}
		row.Right = &entry
	}
	items := make([]folderComparisonRow, 0, len(rows))
	for _, row := range rows {
		switch {
		case blocked[row.Path]:
			row.State = "inconclusive"
		case row.Left == nil:
			row.State = "right_only"
			if left.Truncated || left.State != "ok" {
				row.State = "inconclusive"
			}
		case row.Right == nil:
			row.State = "left_only"
			if right.Truncated || right.State != "ok" {
				row.State = "inconclusive"
			}
		case row.Left.Type != row.Right.Type:
			row.State = "different_type"
		case row.Left.Type == "directory":
			row.State = "directory"
		case row.Left.Size != row.Right.Size || !row.Left.ModifiedAt.Equal(row.Right.ModifiedAt):
			row.State = "different"
		default:
			row.State = "same_metadata"
		}
		items = append(items, *row)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	return items
}

type checksumResult struct {
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
}

func (s *Server) comparisonChecksum(r *http.Request, root folderLocation, entry *fileQueryEntry) (string, bool) {
	if entry == nil || entry.Type != "file" {
		return "", false
	}
	loc := root
	loc.Path = path.Join(root.Path, entry.Path)
	if !normalizeFolder(&loc) || !s.folderPermission(r, loc, "read") {
		return "", false
	}
	var sum checksumResult
	_, status := s.collectNodeResource(r, root.NodeID, "mounts/"+root.MountID+"/files/content", url.Values{"path": {loc.Path}, "sha256": {"1"}}, &sum)
	return sum.SHA256, status == http.StatusOK && len(sum.SHA256) == 64 && sum.Size == entry.Size && sum.ModifiedAt.Equal(entry.ModifiedAt)
}

func (s *Server) compareFolders(w http.ResponseWriter, r *http.Request) {
	if !requireSession(w, r) {
		return
	}
	var input struct {
		Left      folderLocation `json:"left"`
		Right     folderLocation `json:"right"`
		Checksums []string       `json:"checksums"`
	}
	if !decodeJSON(w, r, &input) {
		return
	}
	if !normalizeFolder(&input.Left) || !normalizeFolder(&input.Right) || len(input.Checksums) > 8 {
		writeError(w, r, http.StatusBadRequest, "invalid_comparison", "Informe duas pastas e até oito arquivos para verificação.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	locations := []folderLocation{input.Left, input.Right}
	results := make([]fileQueryResult, 2)
	runFileQueries(2, func(index int) { results[index] = s.queryFolder(r, locations[index], nil, fileQueryLimit, true) })
	items := compareFileRows(results[0], results[1])
	requested := map[string]bool{}
	for _, name := range input.Checksums {
		requested[name] = true
	}
	for index := range items {
		row := &items[index]
		if !requested[row.Path] || row.State == "inconclusive" {
			continue
		}
		left, leftOK := s.comparisonChecksum(r, input.Left, row.Left)
		right, rightOK := s.comparisonChecksum(r, input.Right, row.Right)
		switch {
		case !leftOK || !rightOK:
			row.State = "checksum_unavailable"
		case left == right:
			row.State = "same_checksum"
		default:
			row.State = "different_checksum"
		}
	}
	results[0].Entries = nil
	results[1].Entries = nil
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "left": results[0], "right": results[1]})
}
