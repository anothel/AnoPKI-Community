//go:build renewal59

// SPDX-License-Identifier: MPL-2.0
package main

import (
	"crypto/sha256"
	"fmt"
	"github.com/anothel/anopki/service/internal/store"
	"os"

	"database/sql"
	"github.com/anothel/anopki/service/internal/httpapi"
	"github.com/anothel/anopki/service/internal/lifecycle"
	"testing"
)

func TestC59EnabledBuild(t *testing.T) {
	db, e := sql.Open("sqlite", ":memory:")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if srv, err := serverForRenewal59(t.Context(), &lifecycle.Service{}, httpapi.AuthConfig{Mode: httpapi.AuthModeAPIKey}, httpapi.ACMEConfig{}, db, "sqlite", startupVerifier59()); srv != nil || err == nil {
		t.Fatal("missing migration accepted")
	}
}

func TestC59ReadinessDrift(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err = store.ApplyInitialMigration(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	core, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	check := serviceReadiness59(db, "sqlite", store.NewSQLStore(db), core, false, startupVerifier59())
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	want := func(ok bool) {
		t.Helper()
		err := check(ctx)
		if (err == nil) != ok || err != nil && err.Error() != "renewal ledger unavailable" {
			t.Fatalf("ready=%v err=%v", ok, err)
		}
	}
	want(false)
	const ddl = `CREATE TABLE renewal_dedup (
 scope BLOB PRIMARY KEY NOT NULL CHECK(length(scope)=32),
 payload BLOB NOT NULL CHECK(length(payload)=32),
 enrollment_id TEXT NOT NULL UNIQUE REFERENCES enrollments(id),
 created_at TEXT NOT NULL,
 tombstone INTEGER NOT NULL DEFAULT 0 CHECK(tombstone IN (0,1))
)`
	run("PRAGMA foreign_keys=ON")
	run(ddl)
	run("INSERT INTO schema_migrations VALUES(3,?,CURRENT_TIMESTAMP,0)", fmt.Sprintf("%x", sha256.Sum256([]byte(ddl))))
	want(true)
	for name, pair := range map[string][2]string{
		"dirty":         {"UPDATE schema_migrations SET dirty=1 WHERE version=3", "UPDATE schema_migrations SET dirty=0 WHERE version=3"},
		"readOnly":      {"PRAGMA query_only=ON", "PRAGMA query_only=OFF"},
		"foreignKeys":   {"PRAGMA foreign_keys=OFF", "PRAGMA foreign_keys=ON"},
		"tempTrigger":   {"CREATE TEMP TRIGGER ignored BEFORE INSERT ON main.renewal_dedup BEGIN SELECT RAISE(IGNORE); END", "DROP TRIGGER temp.ignored"},
		"ledgerDropped": {"DROP TABLE renewal_dedup", ddl},
	} {
		t.Run(name, func(t *testing.T) { run(pair[0]); want(false); run(pair[1]); want(true) })
	}
}
