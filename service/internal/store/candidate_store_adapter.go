// SPDX-License-Identifier: MPL-2.0
package store

import (
	"context"
	"database/sql"
	r "github.com/anothel/anopki/service/internal/c59"
	"time"
)

// Candidate only. No registration, migration or HTTP wiring.
func candidate59(ctx context.Context, s *SQLStore, req r.Request, clock func() time.Time, check func(context.Context, Repository) error, create func(context.Context, Repository) (string, error), read func(context.Context, Repository, string) error) (r.Action, string, error) {
	if req.Keys == nil {
		return r.Legacy, "", nil
	}
	if s == nil || !s.postgres || check == nil || create == nil || read == nil {
		return r.Reconcile, "", sql.ErrTxDone
	}
	a := r.Reconcile
	var id string
	err := s.WithinTx(ctx, func(repo Repository) error {
		scoped, ok := repo.(sqlRepository)
		if !ok || !scoped.postgres {
			return sql.ErrTxDone
		}
		var e error
		a, id, e = WithinRenewal59(ctx, repo, req, clock, func(c context.Context) error { return check(c, repo) }, func(c context.Context) (string, error) { return create(c, repo) }, func(c context.Context, k string) error { return read(c, repo, k) })
		return e
	})
	if err != nil {
		if a == r.Deny {
			return r.Deny, "", err
		}
		return r.Reconcile, "", err
	}
	return a, id, nil
}
