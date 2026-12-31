package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
)

const sessionName = "nids_session"
const sessionTTL = 8 * time.Hour

type session struct {
	account
	expires time.Time
}

func decodeBody(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	return mediaType == "application/json" && decoder.Decode(target) == nil && decoder.Decode(new(any)) == io.EOF
}

func (d *dashboard) current(r *http.Request) (account, bool) {
	c, err := r.Cookie(sessionName)
	if err != nil {
		return account{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.sessions[c.Value]
	if !ok || !time.Now().Before(s.expires) {
		delete(d.sessions, c.Value)
		return account{}, false
	}
	return s.account, s.allowed("")
}

func (d *dashboard) valid(r *http.Request) bool {
	_, ok := d.current(r)
	return ok
}

func (d *dashboard) revoke(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for token, s := range d.sessions {
		if s.Username == name || !time.Now().Before(s.expires) {
			delete(d.sessions, token)
		}
	}
}

func setSession(w http.ResponseWriter, r *http.Request, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: sessionName, Value: token, Path: "/api/v2/", MaxAge: maxAge,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(204)
}

func (d *dashboard) login(w http.ResponseWriter, r *http.Request) {
	var input struct{ Username, Password string }
	if !decodeBody(w, r, &input) {
		http.Error(w, "expected JSON credentials", 400)
		return
	}
	if !usernamePattern.MatchString(input.Username) || len(input.Password) > 1024 || input.Password == d.agentKey {
		http.Error(w, "invalid credentials", 401)
		return
	}
	// Bound simultaneous Argon2 memory use and serialize with role changes.
	if !d.actions.TryLock() {
		http.Error(w, "retry later", 429)
		return
	}
	defer d.actions.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	a, err := authenticate(ctx, d.accounts, input.Username, input.Password)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "invalid credentials", 401)
		return
	}
	if err != nil {
		http.Error(w, "account store unavailable", 503)
		return
	}
	d.revoke(a.Username)
	token := rand.Text()
	d.mu.Lock()
	if d.sessions == nil {
		d.sessions = make(map[string]session)
	}
	if prior, err := r.Cookie(sessionName); err == nil {
		delete(d.sessions, prior.Value)
	}
	d.sessions[token] = session{a, time.Now().Add(sessionTTL)}
	d.mu.Unlock()
	setSession(w, r, token, int(sessionTTL.Seconds()))
}

func (d *dashboard) logout(w http.ResponseWriter, r *http.Request) {
	d.actions.Lock()
	defer d.actions.Unlock()
	if c, err := r.Cookie(sessionName); err == nil {
		d.mu.Lock()
		delete(d.sessions, c.Value)
		d.mu.Unlock()
	}
	setSession(w, r, "", -1)
}

// The single analyzer owns session invalidation. Privileged operations also
// verify that the account version is still current in the authoritative DB.
func (d *dashboard) require(role string, next func(http.ResponseWriter, *http.Request, account)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if role != "" {
			d.actions.Lock()
			defer d.actions.Unlock()
		}
		a, ok := d.current(r)
		if !ok {
			http.Error(w, "sign in required", 401)
			return
		}
		if !a.allowed(role) {
			http.Error(w, "forbidden", 403)
			return
		}
		if role != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()
			r = r.WithContext(ctx)
			var active bool
			err := d.accounts.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM accounts
				WHERE username=$1 AND version=$2 AND NOT disabled AND $3=ANY(roles))`, a.Username, a.Version, role).Scan(&active)
			if err != nil {
				http.Error(w, "cannot verify permissions", 503)
				return
			}
			if !active || !d.valid(r) {
				d.revoke(a.Username)
				http.Error(w, "sign in required", 401)
				return
			}
		}
		next(w, r, a)
	}
}
