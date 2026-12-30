// SPDX-License-Identifier: MPL-2.0
package store

import (
	"database/sql"
	"strings"
	"testing"
)

func TestC59Migration(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := ApplyInitialMigration(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	run("PRAGMA foreign_keys=ON")
	run(SQLiteLedgerDDL59)
	if VerifyMigration59(ctx, db, "sqlite") == nil {
		t.Fatal("missing receipt")
	}
	run("INSERT INTO main.schema_migrations VALUES(3,?,CURRENT_TIMESTAMP,0)", migrationChecksum([]byte(SQLiteLedgerDDL59)))
	if err := VerifyMigration59(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{
		"dirty":            "UPDATE main.schema_migrations SET dirty=1 WHERE version=3",
		"wrongChecksum":    "UPDATE main.schema_migrations SET checksum='bad' WHERE version=3",
		"history":          "UPDATE main.schema_migrations SET checksum='bad' WHERE version=1",
		"future":           "INSERT INTO main.schema_migrations VALUES(4,'bad',CURRENT_TIMESTAMP,0)",
		"shadow":           "CREATE TEMP TABLE schema_migrations AS SELECT * FROM main.schema_migrations;DELETE FROM main.schema_migrations WHERE version=3",
		"trigger":          "CREATE TRIGGER blocked BEFORE INSERT ON renewal_dedup BEGIN SELECT RAISE(IGNORE); END",
		"defaultTrue":      "DROP TABLE renewal_dedup; " + strings.Replace(SQLiteLedgerDDL59, "DEFAULT 0", "DEFAULT 1", 1),
		"noDefault":        "DROP TABLE renewal_dedup; " + strings.Replace(SQLiteLedgerDDL59, " DEFAULT 0", "", 1),
		"wrongCreatedType": "DROP TABLE renewal_dedup; " + strings.Replace(SQLiteLedgerDDL59, "created_at TEXT", "created_at INTEGER", 1),
		"missingNotNull":   "DROP TABLE renewal_dedup; " + strings.Replace(SQLiteLedgerDDL59, "payload BLOB NOT NULL", "payload BLOB", 1),
		"cascade":          "DROP TABLE renewal_dedup; " + strings.Replace(SQLiteLedgerDDL59, "REFERENCES enrollments(id)", "REFERENCES enrollments(id) ON DELETE CASCADE", 1),
		"drift":            "DROP TABLE renewal_dedup; CREATE TABLE renewal_dedup(scope,payload,enrollment_id,created_at,tombstone)",
	} {
		t.Run(name, func(t *testing.T) {
			run("SAVEPOINT test59")
			defer run("ROLLBACK TO test59; RELEASE test59")
			run(q)
			if VerifyMigration59(ctx, db, "sqlite") == nil {
				t.Fatal("invalid attestation accepted")
			}
		})
	}
	run("PRAGMA query_only=ON")
	if VerifyMigration59(ctx, db, "sqlite") == nil {
		t.Fatal("read-only connection accepted")
	}
	run("PRAGMA query_only=OFF")
	run("PRAGMA foreign_keys=OFF")
	if VerifyMigration59(ctx, db, "sqlite") == nil {
		t.Fatal("foreign keys disabled")
	}
}
