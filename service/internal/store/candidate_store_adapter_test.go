// SPDX-License-Identifier: MPL-2.0
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	r "github.com/anothel/anopki/service/internal/c59"
	"io"
	"strings"
	"testing"
	"time"
)

func TestC59BeginFailure(t *testing.T) {
	db, err := sql.Open("pgx", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s := NewSQLStore(db)
	if !s.postgres {
		t.Fatal("expected postgres driver")
	}
	check := func(context.Context, Repository) error { t.Fatal("unexpected check"); return nil }
	create := func(context.Context, Repository) (string, error) { t.Fatal("unexpected mutation"); return "", nil }
	read := func(context.Context, Repository, string) error { t.Fatal("unexpected read"); return nil }
	req := r.Request{Keys: []string{"0123456789abcdef"}, Authorized: true, PolicyValid: true, CertificateID: "cert", CredentialID: "identity", CSRPEM: "test", RequestedNotAfter: time.Now().Add(time.Hour)}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	a, id, err := candidate59(ctx, s, req, time.Now, check, create, read)
	if a != r.Reconcile || id != "" || err == nil {
		t.Fatalf("begin failure: %v %q %v", a, id, err)
	}
}

// Offline transaction transcript. No database connection or PG wire traffic.
type pgTrace59 struct {
	mode, trace string
}

func (p *pgTrace59) Connect(context.Context) (driver.Conn, error) { return p, nil }
func (p *pgTrace59) Driver() driver.Driver                        { return p }
func (p *pgTrace59) Open(string) (driver.Conn, error)             { return p, nil }
func (p *pgTrace59) Close() error                                 { return nil }
func (p *pgTrace59) Prepare(string) (driver.Stmt, error)          { return nil, errBad59 }
func (p *pgTrace59) Begin() (driver.Tx, error)                    { p.trace += "B"; return p, nil }
func (p *pgTrace59) Rollback() error                              { p.trace += "R"; return nil }
func (p *pgTrace59) Commit() error {
	p.trace += "C"
	if p.mode == "commit" {
		return errBad59
	}
	return nil
}

type row59 struct {
	n    int
	data []driver.Value
}

func (x *row59) Columns() []string { return make([]string, x.n) }
func (x *row59) Close() error      { return nil }
func (x *row59) Next(dst []driver.Value) error {
	if x.data == nil {
		return io.EOF
	}
	copy(dst, x.data)
	x.data = nil
	return nil
}
func (p *pgTrace59) ExecContext(_ context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	switch {
	case q == path59:
		p.trace += "S"
		if p.mode == "path" {
			return nil, errBad59
		}
	case q == "SELECT pg_advisory_xact_lock($1)":
		p.trace += "L"
		if p.mode == "lock" {
			return nil, errBad59
		}
	case strings.HasPrefix(q, "INSERT INTO public.renewal_dedup"):
		p.trace += "W"
		if p.mode == "write" {
			return nil, errBad59
		}
	default:
		return nil, errBad59
	}
	return driver.RowsAffected(1), nil
}
func (p *pgTrace59) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	switch {
	case strings.HasPrefix(q, "SELECT current_setting('transaction_isolation')"):
		p.trace += "G"
		return &row59{2, []driver.Value{"read committed", false}}, nil
	case q == pin59:
		p.trace += "P"
		if len(args) != 2 || args[0].Value != "c59-owner" || args[1].Value != "c59-cert" {
			return nil, errBad59
		}
		if p.mode == "missing" {
			return &row59{1, nil}, nil
		}
		if p.mode == "optional" {
			return &row59{1, []driver.Value{""}}, nil
		}
		return &row59{1, []driver.Value{"profile"}}, nil
	case q == pinProfile59:
		p.trace += "F"
		if p.mode == "profile" || len(args) != 1 || args[0].Value != "profile" {
			return nil, errBad59
		}
		return &row59{1, []driver.Value{"profile"}}, nil
	case strings.Contains(q, "FROM public.renewal_dedup WHERE scope=$1 FOR UPDATE"):
		p.trace += "Q"
		return &row59{4, nil}, nil
	}
	return nil, errBad59
}
func TestC59PolicyTransaction(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"path", "BSR"}, {"lock", "BSGLR"}, {"missing", "BSGLPR"}, {"profile", "BSGLPFR"},
		{"revoked", "BSGLPFAR"}, {"create", "BSGLPFAQER"}, {"write", "BSGLPFAQEWR"},
		{"commit", "BSGLPFAQEWC"}, {"ok", "BSGLPFAQEWC"}, {"optional", "BSGLPAQEWC"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := &pgTrace59{mode: tc.mode}
			db := sql.OpenDB(p)
			defer db.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			s := &SQLStore{db: db, postgres: true}
			var bound Repository
			a, id, err := candidate59(ctx, s, fixture59(time.Now()), time.Now,
				func(_ context.Context, repo Repository) error {
					bound = repo
					p.trace += "A"
					if tc.mode == "revoked" {
						return errBad59
					}
					return nil
				},
				func(_ context.Context, repo Repository) (string, error) {
					if repo != bound {
						t.Fatal("transaction changed")
					}
					p.trace += "E"
					if tc.mode == "create" {
						return "", errBad59
					}
					return "new", nil
				},
				func(context.Context, Repository, string) error { t.Fatal("unexpected replay"); return errBad59 })
			if p.trace != tc.want {
				t.Fatalf("trace %s want %s", p.trace, tc.want)
			}
			if tc.mode == "ok" || tc.mode == "optional" {
				if err != nil || a != r.Create || id != "new" {
					t.Fatalf("unexpected create %v %v", a, err)
				}
			} else if err == nil || id != "" || a != r.Reconcile && !(tc.mode == "revoked" && a == r.Deny) {
				t.Fatalf("unexpected failure %v %v", a, err)
			}
		})
	}
}
