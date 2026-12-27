// SPDX-License-Identifier: MPL-2.0
package store

import (
	"context"
	"database/sql"
	"errors"
	r "github.com/anothel/anopki/service/internal/c59"
	"time"
)

// READ COMMITTED alone leaves a window between checking request policy
// and publishing the enrollment. Hold the same source rows through commit,
// after taking the per-request advisory lock. Different keys may share the
// same policy rows, but revocation and policy edits must serialize with us.
const path59 = "SET LOCAL search_path = pg_catalog, public, pg_temp"
const pin59 = `SELECT c.certificate_profile_id
FROM public.api_keys AS k
JOIN public.certificates AS c ON c.id=$2
JOIN public.identities AS i ON i.id=c.identity_id
WHERE k.id=$1 FOR SHARE OF k,c,i`
const pinProfile59 = "SELECT id FROM public.certificate_profiles WHERE id=$1 FOR SHARE"

func pinPolicy59(ctx context.Context, tx *sql.Tx, req r.Request) error {
	var profile string
	if err := tx.QueryRowContext(ctx, pin59, req.CredentialID, req.CertificateID).Scan(&profile); err != nil {
		return err
	}
	if profile != "" {
		var id string
		if err := tx.QueryRowContext(ctx, pinProfile59, profile).Scan(&id); err != nil {
			return err
		}
		if id != profile {
			return sql.ErrNoRows
		}
	}
	return nil
}

type renewalLedger59 map[r.Scope]r.Record

// The store lock serializes decisions. The transaction owns a private
// clone, committed with the enrollment, audit record and outbox.
func (tx *memoryTx) withinRenewal59(ctx context.Context, req r.Request, clock func() time.Time, check func(context.Context) error, create func(context.Context) (string, error), read func(context.Context, string) error) (r.Action, string, error) {
	if req.Keys == nil {
		return r.Legacy, "", nil
	}
	if err := ctx.Err(); err != nil {
		return r.Reconcile, "", err
	}
	if err := check(ctx); err != nil {
		return r.Deny, "", err
	}
	at := clock().UTC()
	d := r.Decide(req, at, func(scope r.Scope) (*r.Record, bool) {
		record, ok := tx.renewalLedger[scope]
		if !ok {
			return nil, true
		}
		return &record, true
	})
	switch d.Action {
	case r.Create:
		id, err := create(ctx)
		if err != nil {
			return r.Reconcile, "", err
		}
		if err = ctx.Err(); err != nil {
			return r.Reconcile, "", err
		}
		if _, ok := tx.enrollments[id]; id == "" || !ok {
			return r.Reconcile, "", errors.New("missing enrollment")
		}
		for _, entry := range tx.renewalLedger {
			if entry.EnrollmentID == id {
				return r.Reconcile, "", errors.New("duplicate enrollment mapping")
			}
		}
		if tx.renewalLedger == nil {
			tx.renewalLedger = make(renewalLedger59)
		}
		tx.renewalLedger[d.Scope] = r.Record{Payload: d.Payload, EnrollmentID: id, CreatedAt: at}
		return r.Create, id, nil
	case r.Replay:
		if err := read(ctx, d.EnrollmentID); err != nil {
			return r.Deny, "", err
		}
	}
	return d.Action, d.EnrollmentID, nil
}

// WithinRenewal59 must run inside a repository transaction. PostgreSQL uses the
// same scoped lock as the PG prototype. SQLite requires _txlock=immediate.
func WithinRenewal59(ctx context.Context, repo Repository, req r.Request, clock func() time.Time, check func(context.Context) error, create func(context.Context) (string, error), read func(context.Context, string) error) (r.Action, string, error) {
	if mem, ok := repo.(*memoryTx); ok {
		if mem == nil || clock == nil || check == nil || create == nil || read == nil {
			return r.Reconcile, "", sql.ErrTxDone
		}
		return mem.withinRenewal59(ctx, req, clock, check, create, read)
	}
	scoped, ok := repo.(sqlRepository)
	if !ok {
		return r.Reconcile, "", sql.ErrTxDone
	}
	tx, ok := scoped.exec.(*sql.Tx)
	if !ok {
		return r.Reconcile, "", sql.ErrTxDone
	}
	if scoped.postgres {
		if req.Keys == nil {
			return r.Legacy, "", nil
		}
		if _, bounded := ctx.Deadline(); !bounded || clock == nil || check == nil || create == nil || read == nil {
			return r.Reconcile, "", sql.ErrTxDone
		}
		if _, err := tx.ExecContext(ctx, path59); err != nil {
			return r.Reconcile, "", err
		}
		var pinErr error
		a, id, err := r.Candidate(ctx, tx, req, clock, func(c context.Context) error {
			pinErr = pinPolicy59(c, tx, req)
			if pinErr != nil {
				return pinErr
			}
			return check(c)
		}, create, read)
		if pinErr != nil {
			return r.Reconcile, "", pinErr
		}
		return a, id, err
	}
	if e := check(ctx); e != nil {
		return r.Deny, "", e
	}
	at := clock().UTC()
	d := r.Decide(req, at, func(scope r.Scope) (*r.Record, bool) {
		var row r.Record
		var b []byte
		var stamp string
		e := tx.QueryRowContext(ctx, "SELECT payload,enrollment_id,created_at,tombstone FROM main.renewal_dedup WHERE scope=?", scope[:]).Scan(&b, &row.EnrollmentID, &stamp, &row.Tombstone)
		if errors.Is(e, sql.ErrNoRows) {
			return nil, true
		}
		if e != nil || len(b) != 32 {
			return nil, false
		}
		copy(row.Payload[:], b)
		row.CreatedAt, e = time.Parse(time.RFC3339Nano, stamp)
		return &row, e == nil
	})
	switch d.Action {
	case r.Create:
		id, e := create(ctx)
		if e != nil {
			return r.Reconcile, "", e
		}
		result, e := tx.ExecContext(ctx, "INSERT INTO main.renewal_dedup(scope,payload,enrollment_id,created_at) VALUES (?,?,?,?)", d.Scope[:], d.Payload[:], id, at.Format(time.RFC3339Nano))
		if e != nil {
			return r.Reconcile, "", e
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return r.Reconcile, "", errors.New("missing renewal mapping")
		}
		return r.Create, id, nil
	case r.Replay:
		if e := read(ctx, d.EnrollmentID); e != nil {
			return r.Deny, "", e
		}
	}
	return d.Action, d.EnrollmentID, nil
}

// ReadableLedger59 checks the live schema without reading renewal records. The caller
// remains responsible for attesting migration identity and constraints.
func ReadableLedger59(ctx context.Context, db *sql.DB, driver string) bool {
	if db == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	var query string
	switch driver {
	case "sqlite":
		query = `SELECT (SELECT query_only FROM pragma_query_only())=0
 AND EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='renewal_dedup')
 AND NOT EXISTS (SELECT scope,payload,enrollment_id,created_at,tombstone FROM main.renewal_dedup WHERE 0=1)`
	case "pgx":
		query = `SELECT pg_catalog.current_setting('transaction_read_only')='off'
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_class
 WHERE oid='public.renewal_dedup'::pg_catalog.regclass AND relkind='r'
 AND pg_catalog.has_table_privilege(oid,'INSERT') AND pg_catalog.has_table_privilege(oid,'UPDATE'))
 AND NOT EXISTS (SELECT scope,payload,enrollment_id,created_at,tombstone FROM public.renewal_dedup WHERE FALSE)`
	default:
		return false
	}
	var ok bool
	return db.QueryRowContext(ctx, query).Scan(&ok) == nil && ok
}
