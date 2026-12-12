package auth

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestQQOAuthLinkMapsToRegisteredUser(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, "sqlite", filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer store.Close()

	if _, err := store.RegisterUser(ctx, "owner", "Owner", "OwnerPass1!"); err != nil {
		t.Fatalf("register owner: %v", err)
	}
	member, err := store.RegisterUser(ctx, "member", "Member", "MemberPass1!")
	if err != nil {
		t.Fatalf("register member: %v", err)
	}

	if err := store.LinkOAuth(ctx, "qq", "QQ-OPENID-1", member.ID, "QQ昵称", ""); err != nil {
		t.Fatalf("LinkOAuth() error = %v", err)
	}
	linked, err := store.UserByOAuth(ctx, "qq", "QQ-OPENID-1")
	if err != nil {
		t.Fatalf("UserByOAuth() error = %v", err)
	}
	if linked.ID != member.ID || linked.Username != "member" {
		t.Fatalf("UserByOAuth() user = %+v, want member id=%d", linked, member.ID)
	}
	links, err := store.OAuthLinks(ctx, member.ID)
	if err != nil || len(links) != 1 {
		t.Fatalf("OAuthLinks() = %+v, %v", links, err)
	}
	if err := store.LinkOAuth(ctx, "qq", "QQ-OPENID-1", 1, "其他", ""); !errors.Is(err, ErrOAuthAlreadyLinked) {
		t.Fatalf("LinkOAuth() error = %v, want ErrOAuthAlreadyLinked", err)
	}
	if err := store.UnlinkOAuth(ctx, "qq", member.ID); err != nil {
		t.Fatalf("UnlinkOAuth() error = %v", err)
	}
	if _, err := store.UserByOAuth(ctx, "qq", "QQ-OPENID-1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("UserByOAuth() after unlink error = %v, want sql.ErrNoRows", err)
	}
}
