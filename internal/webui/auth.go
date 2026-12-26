package webui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "den_ui_session"
	sessionTTL    = 12 * time.Hour
)

func HashPassword(password string) (string, error) {
	if password == "" || len(password) > 4096 {
		return "", errors.New("password must contain 1 to 4096 bytes")
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	sum := passwordDigest(password, salt[:])
	return "sha256$" + hex.EncodeToString(salt[:]) + "$" + hex.EncodeToString(sum[:]), nil
}

func passwordDigest(password string, salt []byte) [32]byte {
	data := make([]byte, 0, len(salt)+len(password))
	data = append(data, salt...)
	data = append(data, password...)
	return sha256.Sum256(data)
}

func passwordParts(encoded string) (salt, digest []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 3 || parts[0] != "sha256" || len(parts[1]) < 32 || len(parts[1]) > 128 || len(parts[2]) != 64 {
		return nil, nil, false
	}
	salt, err := hex.DecodeString(parts[1])
	digest, hashErr := hex.DecodeString(parts[2])
	return salt, digest, err == nil && hashErr == nil
}

func VerifyPassword(password, encoded string) bool {
	salt, digest, ok := passwordParts(encoded)
	if !ok || password == "" || len(password) > 4096 {
		return false
	}
	sum := passwordDigest(password, salt)
	return subtle.ConstantTimeCompare(sum[:], digest) == 1
}

type auth struct {
	user, password string
	loopbackOnly   bool
	mu             sync.Mutex
	sessions       map[[32]byte]time.Time
	attempts       map[string]attempt
}

type attempt struct {
	count  int
	expiry time.Time
}

func (a *auth) enabled() bool { return a.user != "" }

func (a *auth) permitted(r *http.Request) bool {
	if !a.enabled() {
		return true
	}
	key, ok := sessionKey(r)
	if !ok {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return time.Now().Before(a.sessions[key])
}

func sessionKey(r *http.Request) ([32]byte, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err == nil && len(cookie.Value) == base64.RawURLEncoding.EncodedLen(32) {
		return sha256.Sum256([]byte(cookie.Value)), true
	}
	return [32]byte{}, false
}

func (a *auth) login(w http.ResponseWriter, r *http.Request) {
	if !a.enabled() {
		reply(w, http.StatusOK, map[string]bool{"authenticated": true})
		return
	}
	credentials, ok := body[struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}](w, r, false)
	if !ok {
		return
	}
	if !a.tryLogin(r.RemoteAddr) {
		failure(w, http.StatusTooManyRequests, "登录尝试过多，请稍后重试")
		return
	}
	pass := VerifyPassword(credentials.Password, a.password)
	if subtle.ConstantTimeCompare([]byte(credentials.Username), []byte(a.user)) != 1 || !pass {
		failure(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		failure(w, http.StatusInternalServerError, "无法创建会话")
		return
	}
	session := base64.RawURLEncoding.EncodeToString(token[:])
	now := time.Now()
	expiry := now.Add(sessionTTL)
	a.mu.Lock()
	for key, until := range a.sessions {
		if !now.Before(until) {
			delete(a.sessions, key)
		}
	}
	if prior, ok := sessionKey(r); ok {
		delete(a.sessions, prior)
	}
	if len(a.sessions) >= 512 {
		a.mu.Unlock()
		failure(w, http.StatusServiceUnavailable, "会话数已达上限")
		return
	}
	a.sessions[sha256.Sum256([]byte(session))] = expiry
	delete(a.attempts, remoteHost(r.RemoteAddr))
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: session, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil, Expires: expiry})
	reply(w, http.StatusOK, map[string]bool{"authenticated": true})
}

func (a *auth) tryLogin(remote string) bool {
	host := remoteHost(remote)
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, item := range a.attempts {
		if !now.Before(item.expiry) {
			delete(a.attempts, key)
		}
	}
	item, found := a.attempts[host]
	if !found {
		if len(a.attempts) >= 1024 {
			return false
		}
		item.expiry = now.Add(time.Minute)
	}
	if item.count >= 10 {
		return false
	}
	item.count++
	a.attempts[host] = item
	return true
}

func (a *auth) logout(w http.ResponseWriter, r *http.Request) {
	if key, ok := sessionKey(r); ok {
		a.mu.Lock()
		delete(a.sessions, key)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: r.TLS != nil, MaxAge: -1})
	reply(w, http.StatusOK, map[string]bool{"authenticated": !a.enabled()})
}

func remoteHost(value string) string {
	if host, _, err := net.SplitHostPort(value); err == nil {
		return host
	}
	return value
}

func isLoopback(host string) bool {
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
