// SPDX-License-Identifier: MPL-2.0
package renewal

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

// Proposal only. The caller owns transaction boundaries, not this function.
const pgGuard = "SELECT current_setting('transaction_isolation'), pg_is_in_recovery()"
const pgLock = "SELECT pg_advisory_xact_lock($1)"

// The approved fixture provisions public. Do not let pg_temp redirect a retry.
const pgRead = "SELECT payload,enrollment_id,created_at,tombstone FROM public.renewal_dedup WHERE scope=$1 FOR UPDATE"
const pgWrite = "INSERT INTO public.renewal_dedup(scope,payload,enrollment_id,created_at) VALUES ($1,$2,$3,$4)"

type pgExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}
type renewalHooks struct {
	// Hooks close over the exact same transaction-scoped store.Repository.
	// Revalidate the principal, source status, CSR and policy after lock acquisition.
	recheck func(context.Context) error
	// Existing renewal callback body: enrollment + audit + outbox or error.
	create func(context.Context) (string, error)
	// Verify the original enrollment belongs to this request and may still be returned.
	readback func(context.Context, string) error
}

var errUncertain = errors.New("renewal outcome requires reconciliation")

// LockID decodes the first eight scope bytes as a signed PostgreSQL bigint.
// Preserve the sign bit so old and new clients lock exactly the same key.
func (s Scope) LockID() (int64, error) {
	var id int64
	_, err := binary.Decode(s[:8], binary.BigEndian, &id)
	return id, err
}

func pgApply(ctx context.Context, tx pgExecutor, r Request, clock func() time.Time, h renewalHooks) (Action, string, error) {
	if r.Keys == nil {
		return Legacy, "", nil
	}
	if _, bounded := ctx.Deadline(); !bounded || clock == nil || tx == nil || h.recheck == nil || h.create == nil || h.readback == nil {
		return Reconcile, "", errUncertain
	}
	// Reject malformed requests before locking. A provisional action cannot create anything.
	pre := Decide(r, clock(), func(Scope) (*Record, bool) { return nil, true })
	if pre.Action != Create {
		return pre.Action, "", nil
	}
	var isolation string
	var replica bool
	if e := tx.QueryRowContext(ctx, pgGuard).Scan(&isolation, &replica); e != nil || isolation != "read committed" || replica {
		return Reconcile, "", errUncertain
	}
	// Collisions serialize unrelated scopes only. Lookup always uses the full digest.
	lock, err := pre.Scope.LockID()
	if err != nil {
		return Reconcile, "", err
	}
	if _, e := tx.ExecContext(ctx, pgLock, lock); e != nil {
		return Reconcile, "", e
	}
	if e := h.recheck(ctx); e != nil {
		return Deny, "", e
	}
	at := clock().UTC()
	d := Decide(r, at, func(s Scope) (*Record, bool) {
		if s != pre.Scope {
			return nil, false
		}
		var rec Record
		var raw []byte
		e := tx.QueryRowContext(ctx, pgRead, s[:]).Scan(&raw, &rec.EnrollmentID, &rec.CreatedAt, &rec.Tombstone)
		if errors.Is(e, sql.ErrNoRows) {
			return nil, true
		}
		if e != nil || len(raw) != 32 {
			return nil, false
		}
		copy(rec.Payload[:], raw)
		return &rec, true
	})
	switch d.Action {
	case Create:
		id, e := h.create(ctx)
		if e != nil {
			return Reconcile, "", e
		}
		if strings.TrimSpace(id) == "" {
			return Reconcile, "", errUncertain
		}
		result, e := tx.ExecContext(ctx, pgWrite, d.Scope[:], d.Payload[:], id, at)
		if e != nil {
			return Reconcile, "", e
		}
		if n, e := result.RowsAffected(); e != nil || n != 1 {
			return Reconcile, "", errUncertain
		}
		return Create, id, nil
	case Replay:
		if e := h.readback(ctx, d.EnrollmentID); e != nil {
			return Deny, "", e
		}
		return Replay, d.EnrollmentID, nil
	case Reconcile:
		return Reconcile, "", errUncertain
	default:
		return d.Action, "", nil
	}
}

func Candidate(ctx context.Context, tx *sql.Tx, r Request, clock func() time.Time, check func(context.Context) error, create func(context.Context) (string, error), read func(context.Context, string) error) (Action, string, error) {
	if tx == nil {
		return Reconcile, "", errUncertain
	}
	return pgApply(ctx, tx, r, clock, renewalHooks{check, create, read})
}
