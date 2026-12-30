package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lib/pq"
	"golang.org/x/crypto/argon2"
)

var usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{2,31}$`)

type account struct {
	Username string   `json:"username"`
	Roles    []string `json:"roles"`
	Disabled bool     `json:"disabled"`
	Version  int64    `json:"version"`
}

func (a account) allowed(role string) bool {
	return !a.Disabled && len(a.Roles) > 0 && (role == "" || slices.Contains(a.Roles, role))
}

func (a account) valid() bool {
	if !usernamePattern.MatchString(a.Username) || len(a.Roles) == 0 || len(a.Roles) > 3 {
		return false
	}
	for i, r := range a.Roles {
		if (r != "viewer" && r != "analyst" && r != "admin") || slices.Contains(a.Roles[:i], r) {
			return false
		}
	}
	return true
}

// Argon2id v19, 19 MiB, two iterations, one lane. Parameters belong to migration 004.
func passwordHash(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
}

func validPassword(password, key string) bool {
	return utf8.ValidString(password) && utf8.RuneCountInString(password) >= 15 && len(password) <= 1024 &&
		strings.TrimSpace(password) != "" && password != key
}

func authenticate(ctx context.Context, db *sql.DB, name, password string) (account, error) {
	var a account
	var salt, digest []byte
	err := db.QueryRowContext(ctx, `SELECT username,roles,disabled,version,salt,argon2id FROM accounts WHERE username=$1`, name).
		Scan(&a.Username, pq.Array(&a.Roles), &a.Disabled, &a.Version, &salt, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		// Do the same amount of password work for an unknown account.
		salt, digest = make([]byte, 16), make([]byte, 32)
	} else if err != nil {
		return account{}, err
	}
	if subtle.ConstantTimeCompare(passwordHash(password, salt), digest) != 1 || !a.allowed("") {
		return account{}, sql.ErrNoRows
	}
	return a, nil
}

var errAccountConflict = errors.New("account conflict")

// The command has no HTTP equivalent. Concurrent first launches cannot both succeed.
func initAdmin(ctx context.Context, db *sql.DB, name, key string, input io.Reader) error {
	a := account{Username: name, Roles: []string{"admin"}}
	raw, err := io.ReadAll(io.LimitReader(input, 1027))
	password := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if err != nil || !a.valid() || strings.ContainsAny(password, "\r\n") || !validPassword(password, key) {
		return errors.New("invalid administrator name or password (15 characters minimum, 1024 bytes maximum)")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err = saveAccount(ctx, db, "", a, password, true); errors.Is(err, errAccountConflict) {
		return errors.New("accounts already initialized")
	} else if err != nil {
		return errors.New("cannot initialize accounts: check database and migration 004")
	}
	return nil
}

// Store the new account state and a password-free audit entry in one transaction.
func saveAccount(ctx context.Context, db *sql.DB, actor string, a account, password string, create bool) error {
	var salt, digest []byte
	if password != "" {
		salt = make([]byte, 16)
		rand.Read(salt)
		digest = passwordHash(password, salt)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	if actor == "" {
		var exists bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM accounts)").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return errAccountConflict
		}
		actor = "@bootstrap"
	}
	var before any
	if create {
		a.Version = 1
		err = tx.QueryRowContext(ctx, `INSERT INTO accounts(username,roles,disabled,salt,argon2id)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING version`, a.Username, pq.Array(a.Roles), a.Disabled, salt, digest).Scan(&a.Version)
		if errors.Is(err, sql.ErrNoRows) {
			return errAccountConflict
		}
	} else {
		var old account
		err = tx.QueryRowContext(ctx, `SELECT username,roles,disabled,version FROM accounts WHERE username=$1`, a.Username).
			Scan(&old.Username, pq.Array(&old.Roles), &old.Disabled, &old.Version)
		if err != nil {
			return err
		}
		if old.Version != a.Version {
			return errAccountConflict
		}
		if old.allowed("admin") && !a.allowed("admin") {
			var another bool
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM accounts WHERE username<>$1 AND NOT disabled AND 'admin'=ANY(roles))`, a.Username).Scan(&another)
			if err != nil {
				return err
			}
			if !another {
				return errAccountConflict
			}
		}
		raw, _ := json.Marshal(old)
		before = string(raw)
		err = tx.QueryRowContext(ctx, `UPDATE accounts SET roles=$2,disabled=$3,version=version+1,
			salt=COALESCE($4,salt),argon2id=COALESCE($5,argon2id) WHERE username=$1 RETURNING version`,
			a.Username, pq.Array(a.Roles), a.Disabled, salt, digest).Scan(&a.Version)
	}
	if err != nil {
		return err
	}
	after, _ := json.Marshal(a)
	_, err = tx.ExecContext(ctx, `INSERT INTO account_audit(actor,username,previous,current_state,password_changed)
		VALUES ($1,$2,$3::jsonb,$4::jsonb,$5)`, actor, a.Username, before, string(after), password != "")
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *dashboard) changeAccount(w http.ResponseWriter, r *http.Request, user account) {
	var input struct {
		Username string   `json:"username"`
		Roles    []string `json:"roles"`
		Disabled *bool    `json:"disabled"`
		Version  int64    `json:"version"`
		Password string   `json:"password"`
	}
	create := r.Method == "POST"
	if !decodeBody(w, r, &input) || (create && input.Version != 0) ||
		(!create && (input.Version < 1 || input.Disabled == nil)) ||
		((create || input.Password != "") && !validPassword(input.Password, d.agentKey)) {
		http.Error(w, "invalid account", 422)
		return
	}
	target := account{Username: input.Username, Roles: input.Roles, Version: input.Version,
		Disabled: input.Disabled != nil && *input.Disabled}
	if !target.valid() {
		http.Error(w, "invalid account", 422)
		return
	}
	err := saveAccount(r.Context(), d.accounts, user.Username, target, input.Password, create)
	switch {
	case errors.Is(err, errAccountConflict):
		http.Error(w, "duplicate account, stale version or last administrator", 409)
	case errors.Is(err, sql.ErrNoRows):
		http.Error(w, "unknown account", 404)
	case err != nil:
		http.Error(w, "account store unavailable", 503)
	default:
		d.revoke(target.Username)
		w.WriteHeader(204)
	}
}

// SQL explicitly selects public fields. Hashes, salts and session tokens never enter JSON.
func listJSON(w http.ResponseWriter, r *http.Request, db *sql.DB, query string, args ...any) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	var data json.RawMessage
	if err := db.QueryRowContext(ctx, fmt.Sprintf("SELECT COALESCE(json_agg(t),'[]') FROM (%s) t", query), args...).Scan(&data); err != nil {
		http.Error(w, "storage unavailable", 503)
		return
	}
	respond(w, 200, data)
}
