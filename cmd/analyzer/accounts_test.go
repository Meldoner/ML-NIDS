package main

import (
	"bytes"
	"testing"
)

func TestRoles(t *testing.T) {
	roles := []string{"viewer", "analyst", "admin"}
	for mask := 0; mask < 8; mask++ {
		a := account{Username: "alex"}
		for i, r := range roles {
			if mask&(1<<i) != 0 {
				a.Roles = append(a.Roles, r)
			}
		}
		if a.valid() != (mask != 0) || a.allowed("") != (mask != 0) || a.allowed("admin") != (mask&4 != 0) || a.allowed("analyst") != (mask&2 != 0) {
			t.Fatalf("incorrect permissions for %v", a.Roles)
		}
		a.Disabled = true
		if a.allowed("") || a.allowed("admin") || a.allowed("analyst") {
			t.Fatal("disabled account allowed")
		}
	}
	for _, bad := range [][]string{{"analyst", "analyst"}, {"root"}, {"viewer", ""}} {
		if (account{Username: "alex", Roles: bad}).valid() {
			t.Fatal(bad)
		}
	}
}

func TestPasswords(t *testing.T) {
	const key = "do not reuse agent key"
	if validPassword(key, key) || validPassword("коротко", key) || !validPassword("проверочный длинный пароль", key) {
		t.Fatal("password policy")
	}
	salt := make([]byte, 16)
	a := passwordHash(key, salt)
	salt[0] = 1
	if len(a) != 32 || bytes.Equal(a, passwordHash(key, salt)) {
		t.Fatal("salt must change hash")
	}
}

func TestOutstandingReviewAfterRestart(t *testing.T) {
	dir := t.TempDir()
	q := testSpool(t, dir, 8192)
	if err := q.enqueue(review("decision")); err != nil {
		t.Fatal(err)
	}
	q.dir.Close()
	q = testSpool(t, dir, 8192)
	if !q.awaitingReview("ep") || q.awaitingReview("other") {
		t.Fatal("lost pending review")
	}
	if _, err := q.drainOne(func(record) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if q.awaitingReview("ep") {
		t.Fatal("review lock not released")
	}
}
