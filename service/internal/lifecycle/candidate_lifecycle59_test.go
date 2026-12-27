// SPDX-License-Identifier: MPL-2.0
package lifecycle

import (
	"context"
	"database/sql"
	"fmt"
	r "github.com/anothel/anopki/service/internal/c59"
	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/store"
	_ "modernc.org/sqlite"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type safeIDs59 struct{ next atomic.Uint64 }

func (g *safeIDs59) NewID() string { return fmt.Sprintf("c59-%d", g.next.Add(1)) }

var errInjectedSQLite59 = fmt.Errorf("fixture reply discarded after confirmed commit: %w", context.DeadlineExceeded)

type lostReply59 struct{ store.Repository }

func (s lostReply59) WithinTx(c context.Context, fn func(store.Repository) error) error {
	if e := s.Repository.WithinTx(c, fn); e != nil {
		return e
	}
	return errInjectedSQLite59
}

func TestC59Lifecycle(t *testing.T)           { fixtureLifecycle59(t, false, false) }
func TestC59ConcurrentLifecycle(t *testing.T) { fixtureLifecycle59(t, true, false) }
func TestC59LedgerShadow(t *testing.T)        { fixtureLifecycle59(t, false, true) }

func fixtureLifecycle59(t *testing.T, parallel, shadow bool) {
	c := t.Context()
	db, e := sql.Open("sqlite", filepath.ToSlash(filepath.Join(t.TempDir(), "renewal.db"))+"?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(8)
	if e = store.ApplyInitialMigration(c, db, "sqlite"); e != nil {
		t.Fatal(e)
	}
	sqlRun := func(q string) {
		t.Helper()
		if _, e := db.Exec(q); e != nil {
			t.Fatal(e)
		}
	}
	sqlRun("CREATE TABLE renewal_dedup(scope BLOB PRIMARY KEY,payload BLOB NOT NULL,enrollment_id TEXT NOT NULL UNIQUE REFERENCES enrollments(id),created_at TEXT NOT NULL,tombstone INTEGER NOT NULL DEFAULT 0)")
	repo := store.NewSQLStore(db)
	clock := fixedClock{now: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)}
	ids := &safeIDs59{}
	svc := New(repo, &fakeIssuer{}, clock, ids)
	old := createPendingEnrollment(t, c, svc)
	if _, e = svc.ApproveEnrollment(c, "approver", old.ID); e != nil {
		t.Fatal(e)
	}
	cert, e := svc.IssueCertificate(c, "issuer", old.ID)
	if e != nil {
		t.Fatal(e)
	}
	req := RenewCertificateRequest{CSRPEM: "renewal-csr-pem", RequestedNotAfter: clock.now.Add(90 * 24 * time.Hour)}
	k := renewal59{credential: "trusted-operator", key: "abcdefgh01234567", allow: func(_ context.Context, _ store.Repository, cred, actor, target string) error {
		if cred != "trusted-operator" || actor != "operator" || target != cert.ID {
			return errRetry59
		}
		return nil
	}}
	counts := func(n int) {
		t.Helper()
		for _, q := range []string{"SELECT count(*) FROM enrollments WHERE source_certificate_id<>''", "SELECT count(*) FROM audit_events WHERE action='certificate.renewal_requested'", "SELECT count(*) FROM outbox_messages WHERE type='certificate.renewal_requested'", "SELECT count(*) FROM renewal_dedup"} {
			var got int
			if e := db.QueryRow(q).Scan(&got); e != nil || got != n {
				t.Fatalf("%s got=%d err=%v", q, got, e)
			}
		}
	}
	if shadow {
		db.SetMaxOpenConns(1)
		sqlRun("CREATE TEMP TABLE renewal_dedup AS SELECT * FROM main.renewal_dedup WHERE 0")
		row, a, err := svc.renew59(c, "operator", cert.ID, req, k)
		if err != nil || a != r.Create || row.ID == "" {
			t.Fatal("initial renewal failed", err)
		}
		var temporary int
		if err := db.QueryRow("SELECT count(*) FROM temp.renewal_dedup").Scan(&temporary); err != nil || temporary != 0 {
			t.Fatal("renewal ledger diverted to temp schema", err)
		}
		sqlRun("DROP TABLE temp.renewal_dedup")
		retry, a, err := svc.renew59(c, "operator", cert.ID, req, k)
		if err != nil || a != r.Replay || retry.ID != row.ID {
			t.Fatal("durable replay failed", err)
		}
		counts(1)
		return
	}
	if parallel {
		const workers = 8
		type result struct {
			id string
			a  r.Action
			e  error
		}
		start := make(chan struct{})
		results := make(chan result, workers)
		for range workers {
			go func() {
				<-start
				row, a, e := svc.renew59(c, "operator", cert.ID, req, k)
				results <- result{row.ID, a, e}
			}()
		}
		close(start)
		var id string
		created, replayed := 0, 0
		for range workers {
			res := <-results
			if id == "" {
				id = res.id
			}
			if res.e != nil || res.id == "" || res.id != id {
				t.Errorf("inconsistent renewal: %v", res.e)
			}
			switch res.a {
			case r.Create:
				created++
			case r.Replay:
				replayed++
			}
		}
		if created != 1 || replayed != workers-1 || db.Stats().OpenConnections < 2 {
			t.Fatal("expected one create and seven replays on multiple connections", created, replayed)
		}
		counts(1)
		// Inject a lost COMMIT reply against a second, independent request.
		k.key = "lost-reply-0123456789"
		if err := (lostReply59{repo}).WithinTx(c, func(store.Repository) error { return context.DeadlineExceeded }); err != context.DeadlineExceeded {
			t.Fatal("real timeout hidden")
		}
		lost := New(lostReply59{repo}, &fakeIssuer{}, clock, ids)
		row, a, err := lost.renew59(c, "operator", cert.ID, req, k)
		if err != errInjectedSQLite59 || a != r.Reconcile || row.ID != "" {
			t.Fatal("uncertain result leaked", a, err)
		}
		counts(2)
		var persisted string
		if e := db.QueryRow("SELECT enrollment_id FROM renewal_dedup WHERE enrollment_id<>?", id).Scan(&persisted); e != nil {
			t.Fatal(e)
		}
		row, a, err = svc.renew59(c, "operator", cert.ID, req, k)
		if err != nil || a != r.Replay || row.ID != persisted {
			t.Fatal("lost reply not recovered", a, err)
		}
		counts(2)
		if v, e := repo.VerifyAuditChain(c); e != nil || !v.Valid {
			t.Fatal("invalid audit")
		}
		return
	}
	call := func(actor string, want r.Action) domain.Enrollment {
		t.Helper()
		row, a, e := svc.renew59(c, actor, cert.ID, req, k)
		if a != want || ((a == r.Create || a == r.Replay) != (e == nil)) || (e != nil && row.ID != "") {
			t.Fatalf("got=%v want=%v err=%v", a, want, e)
		}
		return row
	}
	sqlRun("CREATE TRIGGER skip BEFORE INSERT ON renewal_dedup BEGIN SELECT RAISE(IGNORE); END")
	call("operator", r.Reconcile)
	counts(0)
	sqlRun("DROP TRIGGER skip")
	first := call("operator", r.Create)
	counts(1)
	if _, e = svc.ApproveEnrollment(c, "approver", first.ID); e != nil {
		t.Fatal(e)
	}
	again := call("operator", r.Replay)
	if first.ID != again.ID || again.Status != domain.EnrollmentApproved {
		t.Fatal("not a fresh readback")
	}
	for _, change := range []struct{ column, value string }{
		{"requested_subject", "CN=changed.invalid"},
		{"requested_dns_names", `["changed.invalid"]`},
		{"requested_ip_addresses", `["192.0.2.91"]`},
		{"csr_dns_names", `["changed.invalid"]`},
		{"csr_ip_addresses", `["192.0.2.91"]`},
	} {
		var saved string
		if err := db.QueryRow("SELECT "+change.column+" FROM enrollments WHERE id=?", first.ID).Scan(&saved); err != nil {
			t.Fatal(err)
		}
		replace := func(value string) {
			t.Helper()
			if _, err := db.Exec("UPDATE enrollments SET "+change.column+"=? WHERE id=?", value, first.ID); err != nil {
				t.Fatal(err)
			}
		}
		replace(change.value)
		if got, a, err := svc.renew59(c, "operator", cert.ID, req, k); err == nil || a != r.Deny || got.ID != "" {
			t.Errorf("replayed inconsistent %s: action=%v", change.column, a)
		}
		replace(saved)
		counts(1)
	}
	call("operator", r.Replay)
	call("other", r.Deny)
	req.CSRPEM += "x"
	call("operator", r.Conflict)
	counts(1)
	if v, e := repo.VerifyAuditChain(c); e != nil || !v.Valid {
		t.Fatal("audit chain")
	}
}

type rollback59 struct{ store.Repository }

func (r rollback59) WithinTx(c context.Context, fn func(store.Repository) error) error {
	return r.Repository.WithinTx(c, func(tx store.Repository) error {
		if err := fn(tx); err != nil {
			return err
		}
		return context.Canceled
	})
}

func TestC59MemoryParity(t *testing.T) {
	c := t.Context()
	repo := store.NewMemoryStore()
	var e error
	clock := fixedClock{now: time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)}
	ids := &safeIDs59{}
	svc := New(repo, &fakeIssuer{}, clock, ids)
	old := createPendingEnrollment(t, c, svc)
	if _, e = svc.ApproveEnrollment(c, "approver", old.ID); e != nil {
		t.Fatal(e)
	}
	cert, e := svc.IssueCertificate(c, "issuer", old.ID)
	if e != nil {
		t.Fatal(e)
	}
	req := RenewCertificateRequest{CSRPEM: "renewal-csr-pem", RequestedNotAfter: clock.now.Add(90 * 24 * time.Hour)}
	k := renewal59{credential: "trusted-operator", key: "abcdefgh01234567", allow: func(_ context.Context, _ store.Repository, cred, actor, target string) error {
		if cred != "trusted-operator" || actor != "operator" || target != cert.ID {
			return errRetry59
		}
		return nil
	}}

	sizes := func() [3]int {
		rows, err := repo.ListEnrollments(c)
		if err != nil {
			t.Fatal(err)
		}
		audits, err := repo.ListAuditEvents(c)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := repo.ListOutboxMessages(c, "")
		if err != nil {
			t.Fatal(err)
		}
		return [3]int{len(rows), len(audits), len(msgs)}
	}
	before := sizes()
	failed := New(rollback59{repo}, &fakeIssuer{}, clock, ids)
	if row, a, err := failed.renew59(c, "operator", cert.ID, req, k); err != context.Canceled || a != r.Reconcile || row.ID != "" || sizes() != before {
		t.Fatal("failed transaction leaked", a, err)
	}
	const n = 8
	type result struct {
		id  string
		a   r.Action
		err error
	}
	results := make(chan result, n)
	start := make(chan struct{})
	for range n {
		go func() {
			<-start
			row, a, err := svc.renew59(c, "operator", cert.ID, req, k)
			results <- result{row.ID, a, err}
		}()
	}
	close(start)
	var id string
	created := 0
	for range n {
		res := <-results
		if id == "" {
			id = res.id
		}
		if res.err != nil || res.id == "" || res.id != id {
			t.Fatal("inconsistent replay", res.err)
		}
		switch res.a {
		case r.Create:
			created++
		case r.Replay:
		default:
			t.Fatal("unexpected decision", res.a)
		}
	}
	if created != 1 {
		t.Fatal("multiple writes", created)
	}
	req.RequestedNotAfter = req.RequestedNotAfter.Add(time.Minute)
	if row, a, err := svc.renew59(c, "operator", cert.ID, req, k); err == nil || a != r.Conflict || row.ID != "" {
		t.Fatal("payload conflict not rejected", a, err)
	}
	after := sizes()
	for i := range before {
		if after[i] != before[i]+1 {
			t.Fatal("non-atomic commit", before, after)
		}
	}
	if result, err := repo.VerifyAuditChain(c); err != nil || !result.Valid {
		t.Fatal("invalid audit chain", err)
	}
}
