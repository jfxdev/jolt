package store

import (
	"context"
	"encoding/json"
)

type TransferRecipe struct {
	ID                string          `json:"id"`
	UserID            string          `json:"-"`
	Label             string          `json:"label"`
	DestinationNodeID string          `json:"destination_node_id"`
	Request           json.RawMessage `json:"transfer"`
	CreatedAt         string          `json:"created_at"`
}

func (s *Store) CreateTransferRecipe(ctx context.Context, item TransferRecipe) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO transfer_recipes(id,user_id,label,destination_node_id,request_json,created_at) VALUES(?,?,?,?,?,?)`,
		item.ID, item.UserID, item.Label, item.DestinationNodeID, string(item.Request), item.CreatedAt)
	return err
}

func (s *Store) TransferRecipes(ctx context.Context, userID string) ([]TransferRecipe, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,label,destination_node_id,request_json,created_at FROM transfer_recipes WHERE user_id=? ORDER BY created_at DESC,id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]TransferRecipe, 0)
	for rows.Next() {
		var item TransferRecipe
		var request string
		if err := rows.Scan(&item.ID, &item.Label, &item.DestinationNodeID, &request, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Request = json.RawMessage(request)
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) DeleteTransferRecipe(ctx context.Context, userID, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM transfer_recipes WHERE user_id=? AND id=?`, userID, id)
	return err
}
