// SPDX-License-Identifier: MPL-2.0
package store

import (
	"context"
	"database/sql"
	"errors"
)

// Candidate version 3. The service never executes either DDL. An operator
// must provision and record the exact migration before enabling this build.
const SQLiteLedgerDDL59 = `CREATE TABLE renewal_dedup (
 scope BLOB PRIMARY KEY NOT NULL CHECK(length(scope)=32),
 payload BLOB NOT NULL CHECK(length(payload)=32),
 enrollment_id TEXT NOT NULL UNIQUE REFERENCES enrollments(id),
 created_at TEXT NOT NULL,
 tombstone INTEGER NOT NULL DEFAULT 0 CHECK(tombstone IN (0,1))
)`
const PostgresLedgerDDL59 = `CREATE TABLE public.renewal_dedup (
 scope BYTEA PRIMARY KEY CHECK(octet_length(scope)=32),
 payload BYTEA NOT NULL CHECK(octet_length(payload)=32),
 enrollment_id TEXT NOT NULL UNIQUE REFERENCES public.enrollments(id),
 created_at TIMESTAMPTZ NOT NULL,
 tombstone BOOLEAN NOT NULL DEFAULT FALSE
)`

var errMigration59 = errors.New("renewal migration not attested")

// VerifyMigration59 requires one clean history and the expected ledger.
// Resolve both in one statement, independent of temporary schema shadowing.
func VerifyMigration59(ctx context.Context, db *sql.DB, driver string) error {
	if ctx == nil || ctx.Err() != nil || db == nil {
		return errMigration59
	}
	return verifyMigration59(ctx, db, driver)
}

func verifyMigration59(ctx context.Context, db sqlExecutor, driver string) error {
	var ddl, query string
	switch driver {
	case "sqlite":
		ddl = SQLiteLedgerDDL59
		query = `SELECT (SELECT count(*) FROM main.schema_migrations)=3 AND
 (SELECT count(*) FROM main.schema_migrations WHERE dirty=0 AND
 ((version=1 AND checksum=$1) OR (version=2 AND checksum=$2) OR (version=3 AND checksum=$3)))=3
 AND (SELECT count(DISTINCT version) FROM main.schema_migrations)=3
 AND EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='schema_migrations' AND type='table')
 AND EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='renewal_dedup' AND type='table' AND sql=$4)
 AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='renewal_dedup')
 AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name='renewal_dedup')
 AND (SELECT query_only FROM pragma_query_only())=0
 AND (SELECT foreign_keys FROM pragma_foreign_keys())=1`
	case "pgx":
		ddl = PostgresLedgerDDL59
		query = `SELECT (SELECT count(*) FROM public.schema_migrations)=3 AND
 (SELECT count(*) FROM public.schema_migrations WHERE dirty=false AND
 ((version=1 AND checksum=$1) OR (version=2 AND checksum=$2) OR (version=3 AND checksum=$3)))=3
 AND (SELECT count(DISTINCT version) FROM public.schema_migrations)=3
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_class WHERE oid='public.schema_migrations'::pg_catalog.regclass AND relkind='r')
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE oid='public.renewal_dedup'::pg_catalog.regclass
 AND pg_catalog.current_setting('transaction_read_only')='off'
 AND pg_catalog.current_setting('session_replication_role')='origin'
 AND pg_catalog.has_table_privilege(oid,'SELECT')
 AND pg_catalog.has_table_privilege(oid,'INSERT')
 AND pg_catalog.has_table_privilege(oid,'UPDATE')
 AND relkind='r' AND relpersistence='p' AND NOT relrowsecurity AND NOT relispartition)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_trigger
 WHERE tgrelid='public.renewal_dedup'::pg_catalog.regclass AND (NOT tgisinternal OR tgenabled NOT IN ('O','A')))
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_inherits
 WHERE inhparent='public.renewal_dedup'::pg_catalog.regclass OR inhrelid='public.renewal_dedup'::pg_catalog.regclass)
 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_rewrite
 WHERE ev_class='public.renewal_dedup'::pg_catalog.regclass)
 AND (SELECT count(*) FROM pg_catalog.pg_attribute
 WHERE attrelid='public.renewal_dedup'::pg_catalog.regclass AND attnum>0)=5
 AND (SELECT count(*) FROM pg_catalog.pg_attribute a
 LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE a.attrelid='public.renewal_dedup'::pg_catalog.regclass AND a.attnotnull
 AND NOT a.attisdropped AND a.attidentity='' AND a.attgenerated='' AND a.atttypmod=-1
 AND (a.attnum,a.attname,a.atttypid) IN (
 (1,'scope','pg_catalog.bytea'::pg_catalog.regtype),
 (2,'payload','pg_catalog.bytea'::pg_catalog.regtype),
 (3,'enrollment_id','pg_catalog.text'::pg_catalog.regtype),
 (4,'created_at','pg_catalog.timestamptz'::pg_catalog.regtype),
 (5,'tombstone','pg_catalog.bool'::pg_catalog.regtype))
 AND CASE WHEN a.attnum=5 THEN pg_catalog.pg_get_expr(d.adbin,d.adrelid)='false'
 ELSE d.oid IS NULL END)=5
 AND (SELECT count(*) FROM pg_catalog.pg_constraint
 WHERE conrelid='public.renewal_dedup'::pg_catalog.regclass)=5
 AND (SELECT count(DISTINCT pg_catalog.pg_get_constraintdef(c.oid)) FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='public.renewal_dedup'::pg_catalog.regclass AND c.convalidated AND NOT c.condeferrable
 AND pg_catalog.pg_get_constraintdef(c.oid) IN ('PRIMARY KEY (scope)','UNIQUE (enrollment_id)',
 'CHECK ((octet_length(scope) = 32))','CHECK ((octet_length(payload) = 32))'))=4
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='public.renewal_dedup'::pg_catalog.regclass
 AND c.confrelid='public.enrollments'::pg_catalog.regclass AND c.contype='f'
 AND c.convalidated AND NOT c.condeferrable AND c.confdeltype='a' AND c.confupdtype='a' AND c.confmatchtype='s'
 AND (SELECT count(*) FROM pg_catalog.pg_trigger g
 WHERE g.tgconstraint=c.oid AND g.tgisinternal AND g.tgenabled IN ('O','A')
 AND g.tgrelid=c.confrelid AND g.tgtype IN (9,17))=2
 AND (SELECT count(*) FROM pg_catalog.pg_trigger g
 WHERE g.tgconstraint=c.oid AND g.tgisinternal AND g.tgenabled IN ('O','A')
 AND g.tgrelid=c.conrelid AND g.tgtype IN (5,17))=2
 AND c.conkey=ARRAY[3]::smallint[]
 AND c.confkey=ARRAY[(SELECT attnum FROM pg_catalog.pg_attribute
 WHERE attrelid=c.confrelid AND attname='id')])`
	default:
		return errMigration59
	}
	first, e := initialMigrationPath(driver)
	if e != nil {
		return errMigration59
	}
	audit, e := auditHashChainMigrationPath(driver)
	if e != nil {
		return errMigration59
	}
	args := make([]any, 0, 4)
	for _, path := range []string{first, audit} {
		b, e := migrationFiles.ReadFile(path)
		if e != nil {
			return errMigration59
		}
		args = append(args, migrationChecksum(b))
	}
	args = append(args, migrationChecksum([]byte(ddl)))
	if driver == "sqlite" {
		args = append(args, ddl)
	}
	var ok bool
	if db.QueryRowContext(ctx, query, args...).Scan(&ok) != nil || !ok || ctx.Err() != nil {
		return errMigration59
	}
	return nil
}
