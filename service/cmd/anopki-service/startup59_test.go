// SPDX-License-Identifier: MPL-2.0
package main

import (
	"context"
	"database/sql"
	"testing"

	"github.com/anothel/anopki/service/internal/httpapi"
	"github.com/anothel/anopki/service/internal/lifecycle"
)

func TestC59Startup(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	svc := &lifecycle.Service{}
	var acme httpapi.ACMEConfig
	auth := httpapi.AuthConfig{Mode: httpapi.AuthModeDev}
	if s, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "sqlite", nil); s == nil || err != nil {
		t.Fatal("legacy route failed")
	}
	checks := 0
	verify := func(ctx context.Context, got *sql.DB, driver string) error {
		checks++
		if _, bounded := ctx.Deadline(); !bounded || got != db || driver != "sqlite" {
			t.Fatal("unbound ledger check")
		}
		return nil
	}
	if s, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "sqlite", verify); s != nil || err == nil || checks != 0 {
		t.Fatal("development authentication allowed")
	}
	auth.Mode = httpapi.AuthModeAPIKey
	if s, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "unknown", verify); s != nil || err == nil || checks != 0 {
		t.Fatal("unknown store allowed")
	}
	denied := func(context.Context, *sql.DB, string) error { return context.Canceled }
	if s, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "sqlite", denied); s != nil || err == nil {
		t.Fatal("unprovisioned ledger allowed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s, err := serverForRenewal59(ctx, svc, auth, acme, db, "sqlite", verify); s != nil || err == nil || checks != 0 {
		t.Fatal("cancelled startup allowed")
	}
	for _, ddl := range []string{
		"CREATE TEMP TABLE renewal_dedup(scope,payload,enrollment_id,created_at,tombstone)",
		"CREATE TABLE main.renewal_dedup(scope,payload,enrollment_id,created_at)",
		"DROP TABLE main.renewal_dedup; CREATE VIEW main.renewal_dedup AS SELECT 1 scope,2 payload,3 enrollment_id,4 created_at,5 tombstone",
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatal(err)
		}
		if s, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "sqlite", verify); s != nil || err == nil || err.Error() != "renewal ledger unavailable" {
			t.Fatal("invalid ledger accepted or internal details leaked", ddl, err)
		}
	}
	if _, err := db.Exec(`DROP VIEW main.renewal_dedup;
 CREATE TABLE main.renewal_dedup(scope BLOB PRIMARY KEY,payload BLOB NOT NULL,enrollment_id TEXT NOT NULL UNIQUE REFERENCES enrollments(id),created_at TEXT NOT NULL,tombstone INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	if srv, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "sqlite", verify); srv != nil || err == nil || err.Error() != "renewal ledger unavailable" {
		t.Fatal("query-only ledger accepted or details leaked", err)
	}
	if _, err := db.Exec("PRAGMA query_only=OFF"); err != nil {
		t.Fatal(err)
	}
	if s, err := serverForRenewal59(t.Context(), svc, auth, acme, db, "sqlite", verify); s == nil || err != nil || checks != 5 {
		t.Fatal("provisioned route not installed", err)
	}
}
