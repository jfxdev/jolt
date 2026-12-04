package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestUploadCleanupDefersUnavailableItems(t *testing.T) {
	ctx := context.Background()
	s := openOIDCTestStore(t)
	now := time.Now().Unix()
	if err := s.EnsureAdmin(ctx, "owner", "owner", "hash"); err != nil {
		t.Fatal(err)
	}
	link := UploadRequest{ID: "link", OwnerID: "owner", NodeID: "node", MountID: "m",
		TokenHash: "key", MaxFiles: 101, MaxBytes: 101, ExpiresAt: now - 1}
	if err := s.SaveUploadRequest(ctx, link); err != nil {
		t.Fatal(err)
	}
	batch := UploadRequestBatch{ID: "batch", RequestID: link.ID, KeyHash: "batch-key", State: "uploading", CreatedAt: now}
	for index := range 101 {
		id := fmt.Sprintf("file-%03d", index)
		batch.Files = append(batch.Files, UploadRequestFile{ID: id, Name: id, Size: 1, State: "reserved"})
	}
	if _, err := s.CreateUploadBatch(ctx, link, batch); err != nil {
		t.Fatal(err)
	}
	first, err := s.UploadCleanup(ctx, now)
	if err != nil || len(first) != 100 {
		t.Fatalf("first cleanup page: %d %v", len(first), err)
	}
	for _, item := range first {
		if err := s.RecordUploadCleanup(ctx, item.FileID, now+300); err != nil {
			t.Fatal(err)
		}
	}
	next, err := s.UploadCleanup(ctx, now+60)
	if err != nil || len(next) != 1 || next[0].FileID != "file-100" {
		t.Fatalf("cleanup after backoff: %+v %v", next, err)
	}
	retry, err := s.UploadCleanup(ctx, now+300)
	if err != nil || len(retry) != 100 || retry[1].FileID != "file-000" {
		t.Fatalf("deferred items did not become eligible: %d %v", len(retry), err)
	}
}

func TestRecentFoldersKeepNewestVisitAndLimitAfterUnpin(t *testing.T) {
	ctx := context.Background()
	s := openOIDCTestStore(t)
	if err := s.EnsureAdmin(ctx, "owner", "owner", "hash"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.SaveNode(ctx, Node{ID: "node", Name: "node", Endpoint: "http://node.test", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for index := range 24 {
		folder := FolderShortcut{NodeID: "node", MountID: "m", Path: fmt.Sprintf("recent-%02d", index),
			VisitedAt: now.Add(time.Duration(index) * time.Millisecond).Format(FolderVisitTimeFormat)}
		if err := s.PutFolderShortcut(ctx, "owner", folder, true); err != nil {
			t.Fatal(err)
		}
	}
	pin := FolderShortcut{NodeID: "node", MountID: "m", Path: "pin", Label: "Favorite"}
	if err := s.PutFolderShortcut(ctx, "owner", pin, false); err != nil {
		t.Fatal(err)
	}
	for _, visit := range []time.Time{now.Add(time.Second), now.Add(-time.Second)} {
		pin.VisitedAt = visit.Format(FolderVisitTimeFormat)
		if err := s.PutFolderShortcut(ctx, "owner", pin, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UnpinFolderShortcut(ctx, "owner", pin); err != nil {
		t.Fatal(err)
	}
	items, err := s.FolderShortcuts(ctx, "owner")
	if err != nil || len(items) != 24 || items[0].Path != "pin" || items[0].VisitedAt != now.Add(time.Second).Format(FolderVisitTimeFormat) {
		t.Fatalf("recent folders: %+v %v", items, err)
	}
}
