package httpapi

import (
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"yyb_go/internal/auth"
)

const (
	qqAuthorizeURL = "https://graph.qq.com/oauth2.0/authorize"
	qqTokenURL     = "https://graph.qq.com/oauth2.0/token"
	qqOpenIDURL    = "https://graph.qq.com/oauth2.0/me"
	qqUserInfoURL  = "https://graph.qq.com/user/get_user_info"
	qqStateCookie  = "yyb_qq_state"
)

func (a *App) qqEnabled() bool {
	return a.cfg.QQAppID != "" && a.cfg.QQAppKey != "" && a.cfg.QQRedirectURI != ""
}

func qqGet(client *http.Client, rawURL string) ([]byte, error) {
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("QQ 返回 HTTP %d: %s", resp.StatusCode, qqLimit(strings.TrimSpace(string(body)), 300))
	}
	return body, nil
}

func qqLimit(value string, max int) string {
	if len(value) > max {
		return value[:max]
	}
	return value
}

func parseQQObject(body []byte) (map[string]any, error) {
	text := strings.TrimSpace(string(body))
	if i := strings.Index(text, "("); i >= 0 && strings.HasSuffix(text, ")") {
		text = strings.TrimSpace(text[i+1 : len(text)-1])
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(text), &result); err != nil {
		return nil, err
	}
	return result, nil
}

func qqString(m map[string]any, key string) string {
	if value, ok := m[key].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func qqAPIError(m map[string]any) error {
	value, ok := m["error"]
	if !ok || value == nil {
		return nil
	}
	return fmt.Errorf("QQ 授权失败 %v：%s", value, qqString(m, "error_description"))
}

func (a *App) qqAccessToken(code string) (string, error) {
	query := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {a.cfg.QQAppID},
		"client_secret": {a.cfg.QQAppKey},
		"code":          {code},
		"redirect_uri":  {a.cfg.QQRedirectURI},
		"fmt":           {"json"},
	}
	client := &http.Client{Timeout: 10 * time.Second}
	body, err := qqGet(client, qqTokenURL+"?"+query.Encode())
	if err != nil {
		return "", err
	}
	data, err := parseQQObject(body)
	if err != nil {
		return "", err
	}
	if err := qqAPIError(data); err != nil {
		return "", err
	}
	token := qqString(data, "access_token")
	if token == "" {
		return "", fmt.Errorf("QQ 未返回 access_token")
	}
	return token, nil
}

func (a *App) qqOpenID(accessToken string) (string, error) {
	query := url.Values{"access_token": {accessToken}, "fmt": {"json"}}
	body, err := qqGet(&http.Client{Timeout: 10 * time.Second}, qqOpenIDURL+"?"+query.Encode())
	if err != nil {
		return "", err
	}
	data, err := parseQQObject(body)
	if err != nil {
		return "", err
	}
	if err := qqAPIError(data); err != nil {
		return "", err
	}
	openID := qqString(data, "openid")
	if openID == "" {
		return "", fmt.Errorf("QQ 未返回 openid")
	}
	return openID, nil
}

func (a *App) qqProfile(accessToken, openID string) (string, string) {
	query := url.Values{
		"access_token":       {accessToken},
		"oauth_consumer_key": {a.cfg.QQAppID},
		"openid":             {openID},
	}
	body, err := qqGet(&http.Client{Timeout: 10 * time.Second}, qqUserInfoURL+"?"+query.Encode())
	if err != nil {
		return "QQ用户", ""
	}
	data, err := parseQQObject(body)
	if err != nil {
		return "QQ用户", ""
	}
	nickname := qqString(data, "nickname")
	if nickname == "" {
		nickname = "QQ用户"
	}
	avatar := qqString(data, "figureurl_qq_2")
	if avatar == "" {
		avatar = qqString(data, "figureurl_qq_1")
	}
	return nickname, avatar
}

func (a *App) setQQState(w http.ResponseWriter, mode string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	state := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     qqStateCookie,
		Value:    state + "." + mode,
		Path:     "/",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   a.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return state, nil
}

func (a *App) readQQState(r *http.Request, state string) (string, bool) {
	cookie, err := r.Cookie(qqStateCookie)
	if err != nil || state == "" {
		return "", false
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 2 {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(parts[0]), []byte(state)) != 1 {
		return "", false
	}
	if parts[1] != "login" && parts[1] != "bind" {
		return "", false
	}
	return parts[1], true
}

func (a *App) clearQQState(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: qqStateCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteLaxMode})
}

func (a *App) sessionUserFromRequest(r *http.Request) (*auth.User, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil || a.auth == nil {
		return nil, err
	}
	user, _, err := a.auth.UserBySession(r.Context(), cookie.Value)
	if err != nil {
		return nil, err
	}
	return user, nil
}

func (a *App) handleQQStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"enabled": a.qqEnabled()})
}

func (a *App) handleQQLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	if !a.qqEnabled() {
		writeError(w, 400, "QQ 登录未配置")
		return
	}
	mode := "login"
	if r.URL.Query().Get("bind") == "1" {
		mode = "bind"
		user, err := a.sessionUserFromRequest(r)
		if err != nil || user == nil {
			writeError(w, 401, "请先登录账号后再绑定 QQ")
			return
		}
	}
	state, err := a.setQQState(w, mode)
	if err != nil {
		writeError(w, 500, "生成 QQ 登录状态失败")
		return
	}
	query := url.Values{
		"response_type": {"code"},
		"client_id":     {a.cfg.QQAppID},
		"redirect_uri":  {a.cfg.QQRedirectURI},
		"state":         {state},
		"scope":         {"get_user_info"},
	}
	http.Redirect(w, r, qqAuthorizeURL+"?"+query.Encode(), http.StatusFound)
}

func (a *App) handleQQCallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, 405, "method not allowed")
		return
	}
	if !a.qqEnabled() {
		writeError(w, 400, "QQ 登录未配置")
		return
	}
	mode, ok := a.readQQState(r, r.URL.Query().Get("state"))
	if !ok {
		a.clearQQState(w)
		writeError(w, 400, "QQ 登录状态校验失败，请重新发起")
		return
	}
	a.clearQQState(w)
	if errText := r.URL.Query().Get("error_description"); errText != "" {
		writeError(w, 400, "QQ 授权失败："+errText)
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		writeError(w, 400, "QQ 未返回授权 code")
		return
	}
	token, err := a.qqAccessToken(code)
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	openID, err := a.qqOpenID(token)
	if err != nil {
		writeError(w, 502, err.Error())
		return
	}
	nickname, avatar := a.qqProfile(token, openID)
	linked, err := a.auth.UserByOAuth(r.Context(), "qq", openID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		writeError(w, 500, "查询 QQ 绑定失败")
		return
	}
	if mode == "bind" {
		user, err := a.sessionUserFromRequest(r)
		if err != nil || user == nil {
			writeError(w, 401, "登录会话已失效，请重新登录后再绑定")
			return
		}
		if linked != nil && linked.ID != user.ID {
			writeError(w, 400, "该 QQ 已绑定其他账号")
			return
		}
		if linked == nil {
			if err := a.auth.LinkOAuth(r.Context(), "qq", openID, user.ID, nickname, avatar); err != nil {
				writeError(w, 500, "绑定 QQ 失败："+err.Error())
				return
			}
		}
		http.Redirect(w, r, "/settings?qq=bound", http.StatusFound)
		return
	}
	if linked == nil || !linked.Enabled {
		http.Redirect(w, r, "/login?qq=unbound", http.StatusFound)
		return
	}
	sessionToken, _, err := a.auth.CreateSession(r.Context(), linked.ID, r.UserAgent(), clientIP(r), a.cfg.SessionDuration)
	if err != nil {
		writeError(w, 500, "创建登录会话失败")
		return
	}
	setSessionCookie(w, sessionToken, a.cfg.CookieSecure, a.cfg.SessionDuration)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (a *App) handleOAuthLinks(w http.ResponseWriter, r *http.Request) {
	user, _ := currentAuth(r)
	if user == nil {
		writeError(w, 401, "未登录")
		return
	}
	links, err := a.auth.OAuthLinks(r.Context(), user.ID)
	if err != nil {
		writeError(w, 500, "读取第三方绑定失败")
		return
	}
	writeJSON(w, 200, map[string]any{"links": links})
}

func (a *App) handleQQUnlink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, 405, "method not allowed")
		return
	}
	user, _ := currentAuth(r)
	if user == nil {
		writeError(w, 401, "未登录")
		return
	}
	if err := a.auth.UnlinkOAuth(r.Context(), "qq", user.ID); err != nil {
		writeError(w, 500, "解绑 QQ 失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
