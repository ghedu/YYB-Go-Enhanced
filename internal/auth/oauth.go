package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type OAuthLink struct {
	Provider string `json:"provider"`
	OpenID   string `json:"openid"`
	UserID   int64  `json:"user_id"`
	Nickname string `json:"nickname"`
	Avatar   string `json:"avatar"`
}

var ErrOAuthAlreadyLinked = errors.New("该第三方账号已绑定其他用户")

func normalizeOAuth(provider, openID string) (string, string) {
	return strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(openID)
}

func (s *Store) OAuthUserID(ctx context.Context, provider, openID string) (int64, error) {
	provider, openID = normalizeOAuth(provider, openID)
	var userID int64
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM oauth_links WHERE provider=? AND openid=?", provider, openID).Scan(&userID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return userID, err
}

func (s *Store) UserByOAuth(ctx context.Context, provider, openID string) (*User, error) {
	provider, openID = normalizeOAuth(provider, openID)
	var id int64
	err := s.db.QueryRowContext(ctx, "SELECT user_id FROM oauth_links WHERE provider=? AND openid=?", provider, openID).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetUser(ctx, id)
}

func (s *Store) LinkOAuth(ctx context.Context, provider, openID string, userID int64, nickname, avatar string) error {
	provider, openID = normalizeOAuth(provider, openID)
	if provider == "" || openID == "" || userID <= 0 {
		return errors.New("第三方账号绑定参数不完整")
	}
	existing, err := s.OAuthUserID(ctx, provider, openID)
	if err != nil {
		return err
	}
	if existing != 0 {
		if existing == userID {
			return nil
		}
		return ErrOAuthAlreadyLinked
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx, "INSERT INTO oauth_links (provider, openid, user_id, nickname, avatar, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		provider, openID, userID, trimTo(nickname, 255), trimTo(avatar, 2000), now, now)
	return err
}

func (s *Store) OAuthLinks(ctx context.Context, userID int64) ([]OAuthLink, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT provider, openid, user_id, nickname, avatar FROM oauth_links WHERE user_id=? ORDER BY provider, openid", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OAuthLink
	for rows.Next() {
		var link OAuthLink
		if err := rows.Scan(&link.Provider, &link.OpenID, &link.UserID, &link.Nickname, &link.Avatar); err != nil {
			return nil, err
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

func (s *Store) UnlinkOAuth(ctx context.Context, provider string, userID int64) error {
	provider, _ = normalizeOAuth(provider, "")
	_, err := s.db.ExecContext(ctx, "DELETE FROM oauth_links WHERE provider=? AND user_id=?", provider, userID)
	return err
}
