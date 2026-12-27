// SPDX-License-Identifier: MPL-2.0
package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	r "github.com/anothel/anopki/service/internal/c59"
	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/lifecycle"
	"github.com/anothel/anopki/service/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"io"
	_ "modernc.org/sqlite"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestC59HTTP(t *testing.T) {
	c := t.Context()
	db, e := sql.Open("sqlite", ":memory:?_txlock=immediate")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if e = store.ApplyInitialMigration(c, db, "sqlite"); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("CREATE TABLE renewal_dedup(scope BLOB PRIMARY KEY,payload BLOB NOT NULL,enrollment_id TEXT NOT NULL UNIQUE REFERENCES enrollments(id),created_at TEXT NOT NULL,tombstone INTEGER NOT NULL DEFAULT 0)"); e != nil {
		t.Fatal(e)
	}
	repo := store.NewSQLStore(db)
	issuer := &fakeIssuer{}
	svc := lifecycle.New(repo, issuer, fixedClock{now: testNow}, &fakeIDGenerator{})
	api := &testAPI{ctx: c, service: svc, issuer: issuer, repo: repo}
	cert := api.createCertificate(t)
	issue := func(name string, scope domain.APIKeyScope) lifecycle.CreateAPIKeyResult {
		k, e := svc.CreateAPIKey(c, "admin", lifecycle.CreateAPIKeyRequest{Name: name, Actor: "operator", Scopes: []domain.APIKeyScope{scope}})
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	write := issue("write", domain.APIKeyScopeWrite)
	read := issue("read", domain.APIKeyScopeRead)
	s := NewWithAuth(svc, AuthConfig{Mode: AuthModeAPIKey})
	csr := "renewal-csr-pem"
	key := "0123456789abcdef"
	call := func(token string, want int, keys ...string) string {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"csr_pem": csr, "requested_not_after": testNow.Add(90 * 24 * time.Hour)})
		q := httptest.NewRequest("POST", "/certificates/"+cert.ID+"/renew", bytes.NewReader(b))
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set("X-Actor", "spoofed")
		if token != "" {
			q.Header.Set("Authorization", "Bearer "+token)
		}
		for _, k := range keys {
			q.Header.Add("Idempotency-Key", k)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, q)
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
		if want >= 400 {
			return ""
		}
		var out apiEnrollment
		if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil || out.ID == "" {
			t.Fatal("missing enrollment")
		}
		return out.ID
	}
	first := call(write.Token, 201, key)
	s.keyed59 = true
	second := call(write.Token, 201)
	call("", 401, key)
	call(read.Token, 403, key)
	call(write.Token, 400, key, key)
	call(write.Token, 400, "short")
	csr = ""
	call(write.Token, 400, key)
	csr = "renewal-csr-pem"
	if _, e := db.Exec("CREATE TRIGGER fail59 BEFORE INSERT ON renewal_dedup BEGIN SELECT RAISE(IGNORE); END"); e != nil {
		t.Fatal(e)
	}
	call(write.Token, 503, key)
	if _, e := db.Exec("DROP TRIGGER fail59"); e != nil {
		t.Fatal(e)
	}
	created := call(write.Token, 201, key)
	if first == second || created == second || created == first || call(write.Token, 200, key) != created {
		t.Fatal("id mismatch")
	}
	csr += "x"
	call(write.Token, 409, key)
	csr = "renewal-csr-pem"
	if _, e := svc.DisableAPIKey(c, "admin", write.Key.ID); e != nil {
		t.Fatal(e)
	}
	call(write.Token, 401, key)
	var count int
	if e := db.QueryRow("SELECT count(*) FROM audit_events WHERE action='certificate.renewal_requested' AND actor='operator'").Scan(&count); e != nil || count != 3 {
		t.Fatal("unexpected success audit count", count, e)
	}
	if v, e := repo.VerifyAuditChain(c); e != nil || !v.Valid {
		t.Fatal("invalid chain")
	}
}

// Force a response body write failure after the handler has committed.
type brokenReply59 struct {
	*httptest.ResponseRecorder
	tried bool
}

func (w *brokenReply59) Write(_ []byte) (int, error) {
	w.tried = true
	return 0, io.ErrClosedPipe
}

func TestC59HTTPTransaction(t *testing.T) {
	for _, fault := range []string{"audit", "outbox", "ledger", "lost_response"} {
		t.Run(fault, func(t *testing.T) {
			verifyHTTP59(t, t.Context(), fault, nil)
		})
	}
}

type raceID59 struct{ next atomic.Uint64 }

func (g *raceID59) NewID() string {
	return fmt.Sprintf("fixture-%d", g.next.Add(1))
}

func verifyHTTP59(t *testing.T, ctx context.Context, fault string, field *sql.DB) {
	checkHTTP59(t, ctx, fault, field, nil)
}

func checkHTTP59(t *testing.T, ctx context.Context, fault string, field *sql.DB, race *raceFixture59) {
	t.Helper()
	path := filepath.ToSlash(filepath.Join(t.TempDir(), "renewal.db")) + "?_txlock=immediate&_pragma=foreign_keys(1)"
	ids := &raceID59{}
	var db *sql.DB
	var repo *store.SQLStore
	var svc *lifecycle.Service
	issuer := &fakeIssuer{}
	var server *Server
	open := func() {
		t.Helper()
		var err error
		if field != nil {
			db = field
		} else {
			db, err = sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			pool := db
			t.Cleanup(func() { pool.Close() })
			db.SetMaxOpenConns(1)
		}
		repo = store.NewSQLStore(db)
		svc = lifecycle.New(repo, issuer, fixedClock{now: testNow}, ids)
		if dev, err := NewWithKeyedRenewal(svc, AuthConfig{Mode: AuthModeDev}, ACMEConfig{}, nil); dev != nil || err == nil {
			t.Fatal("dev mode accepted")
		}
		server, err = NewWithKeyedRenewal(svc, AuthConfig{Mode: AuthModeAPIKey}, ACMEConfig{}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	open()
	exec := func(stmt string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	ledger := "main.renewal_dedup"
	match := "e.id=? AND e.source_certificate_id=? AND d.tombstone=0"
	if field != nil {
		ledger = "public.renewal_dedup"
		match = "e.id=$1 AND e.source_certificate_id=$2 AND NOT d.tombstone"
	} else {
		if err := store.ApplyInitialMigration(ctx, db, "sqlite"); err != nil {
			t.Fatal(err)
		}
		if err := migrateHTTP59(ctx, db, "sqlite"); err != nil {
			t.Fatal(err)
		}
	}
	driverName := "sqlite"
	if field != nil {
		driverName = "pgx"
	}
	if store.VerifyMigration59(ctx, db, driverName) != nil || !store.ReadableLedger59(ctx, db, driverName) {
		t.Fatal("renewal startup probe refused migrated database")
	}
	api := &testAPI{ctx: ctx, service: svc, issuer: issuer, repo: repo}
	cert := api.createCertificate(t)
	k, err := svc.CreateAPIKey(ctx, "admin", lifecycle.CreateAPIKeyRequest{Name: "txn", Actor: "operator", Scopes: []domain.APIKeyScope{domain.APIKeyScopeWrite}})
	if err != nil {
		t.Fatal("fixture API key creation failed")
	}
	const key = "fixture-unique-59"
	const csr = "renewal-csr-pem"
	deadline := testNow.Add(90 * 24 * time.Hour)
	newRequest := func(input string) *http.Request {
		t.Helper()
		body, err := json.Marshal(map[string]any{"csr_pem": input, "requested_not_after": deadline})
		if err != nil {
			t.Fatal(err)
		}
		q := httptest.NewRequestWithContext(ctx, "POST", "/certificates/"+cert.ID+"/renew", bytes.NewReader(body))
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set("Authorization", "Bearer "+k.Token)
		q.Header.Set("X-Actor", "spoofed")
		q.Header.Set("Idempotency-Key", key)
		return q
	}
	request := func(want int, input string) string {
		t.Helper()
		q := newRequest(input)
		w := httptest.NewRecorder()
		if fault == "lost_response" && want == 201 {
			drop := &brokenReply59{ResponseRecorder: w}
			server.ServeHTTP(drop, q)
			if !drop.tried || w.Code != 201 || w.Body.Len() != 0 {
				t.Fatal("no failed write after commit")
			}
			var id string
			if err := db.QueryRowContext(ctx, "SELECT enrollment_id FROM "+ledger).Scan(&id); err != nil || id == "" {
				t.Fatal("commit absent after response loss")
			}
			return id
		}
		server.ServeHTTP(w, q)
		if w.Code != want {
			t.Fatalf("HTTP %d want %d", w.Code, want)
		}
		if strings.Contains(w.Body.String(), k.Token) || strings.Contains(w.Body.String(), key) {
			t.Fatal("secret in response")
		}
		if want >= 400 {
			return ""
		}
		var result apiEnrollment
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.ID == "" {
			t.Fatal("missing ID")
		}
		return result.ID
	}
	counts := func(want int) {
		t.Helper()
		for _, table := range []string{"enrollments WHERE source_certificate_id<>''", "audit_events WHERE action='certificate.renewal_requested'", "outbox_messages WHERE type='certificate.renewal_requested'", ledger} {
			var n int
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil || n != want {
				t.Fatalf("%s got %d want %d", table, n, want)
			}
		}
		if chain, err := repo.VerifyAuditChain(ctx); err != nil || !chain.Valid {
			t.Fatal("invalid audit chain")
		}
	}
	counts(0)
	if fault != "lost_response" {
		target := map[string]string{"audit": "audit_events WHEN NEW.action='certificate.renewal_requested'", "outbox": "outbox_messages WHEN NEW.type='certificate.renewal_requested'", "ledger": "renewal_dedup"}[fault]
		exec("CREATE TRIGGER inject59 BEFORE INSERT ON " + target + " BEGIN SELECT RAISE(ABORT,'fixture'); END")
		request(503, csr)
		counts(0)
		exec("DROP TRIGGER inject59")
	}
	expected := r.Decide(r.Request{CredentialID: k.Key.ID, CertificateID: cert.ID, CSRPEM: csr, RequestedNotAfter: deadline, Keys: []string{key}, Authorized: true, PolicyValid: true}, testNow, func(r.Scope) (*r.Record, bool) { return nil, true })
	var committed string
	if race == nil {
		committed = request(201, csr)
	} else {
		if expected.Action != r.Create {
			t.Fatal("invalid race fixture")
		}
		makeServer := func(pool *sql.DB) *Server {
			instance := lifecycle.New(store.NewSQLStore(pool), &fakeIssuer{}, fixedClock{now: testNow}, ids)
			h, err := NewWithKeyedRenewal(instance, AuthConfig{Mode: AuthModeAPIKey}, ACMEConfig{}, nil)
			if err != nil {
				t.Fatal("cannot create isolated handler")
			}
			return h
		}
		lock, err := expected.Scope.LockID()
		if err != nil {
			t.Fatal(err)
		}
		committed = race.contend(t, ctx, db, lock, makeServer, [2]*http.Request{newRequest(csr), newRequest(csr)})
		start := time.Now()
		field = race.fresh(t, ctx)
		race.sample.Reconnect = time.Since(start)
		defer field.Close()
	}
	counts(1)
	// SQLite reopens the file. The opt-in race lane has closed both
	// contenders and will now replay using a third, independent backend.
	if field == nil {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
	open()
	if store.VerifyMigration59(ctx, db, driverName) != nil {
		t.Fatal("unattested replay connection")
	}
	start := time.Now()
	replay := request(200, csr)
	if race != nil {
		race.sample.Replay = time.Since(start)
	}
	if replay != committed {
		t.Fatal("replay changed ID")
	}
	request(409, csr+"x")
	counts(1)
	var scope, payload []byte
	var audit, outbox string
	err = db.QueryRowContext(ctx, "SELECT d.scope,d.payload,a.metadata_json,o.payload_json FROM "+ledger+" d JOIN enrollments e ON d.enrollment_id=e.id JOIN audit_events a ON a.resource_id=e.id AND a.resource_type='enrollment' JOIN outbox_messages o ON o.type=a.action WHERE "+match+" AND a.action='certificate.renewal_requested' AND a.actor='operator'", replay, cert.ID).Scan(&scope, &payload, &audit, &outbox)
	if err != nil || expected.Action != r.Create || !bytes.Equal(scope, expected.Scope[:]) || !bytes.Equal(payload, expected.Payload[:]) {
		t.Fatal("ledger correlation failed")
	}
	for _, doc := range []string{audit, outbox} {
		var fields map[string]any
		if json.Unmarshal([]byte(doc), &fields) != nil || fields["enrollment_id"] != replay || fields["certificate_id"] != cert.ID || strings.Contains(doc, key) || strings.Contains(doc, k.Token) || strings.Contains(doc, csr) {
			t.Fatal("event correlation or redaction failed")
		}
	}
	var meta map[string]any
	if json.Unmarshal([]byte(audit), &meta) != nil || meta["api_key_id"] != k.Key.ID || meta["auth_method"] != "api_key" {
		t.Fatal("missing authenticated actor evidence")
	}
	if race != nil {
		race.finish(t, ctx, db)
	}
}

// Mirror the private store test gate here because HTTP tests cannot import
// another package's _test.go helpers. Never source a DSN from the environment.
func gate59(id string, port int, approved bool) bool {
	return approved && regexp.MustCompile("^c59_[a-f0-9]{16}$").MatchString(id) && port >= 1024 && port <= 65535
}

// Only called on the disposable fixture after its initial migrations.
// Exercise the same DDL bytes and version receipt as the startup verifier.
func migrateHTTP59(ctx context.Context, db *sql.DB, driver string) error {
	var ddl, history string
	switch driver {
	case "pgx":
		ddl, history = store.PostgresLedgerDDL59, "public.schema_migrations"
	case "sqlite":
		ddl, history = store.SQLiteLedgerDDL59, "main.schema_migrations"
	default:
		return errors.New("unsupported renewal fixture")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, ddl); err != nil {
		return err
	}
	receipt, err := tx.ExecContext(ctx, "INSERT INTO "+history+" (version,checksum,applied_at,dirty) VALUES(3,$1,CURRENT_TIMESTAMP,FALSE)", fmt.Sprintf("%x", sha256.Sum256([]byte(ddl))))
	if err != nil {
		return err
	}
	if n, err := receipt.RowsAffected(); err != nil || n != 1 {
		return errors.New("missing fixture receipt")
	}
	return tx.Commit()
}

func TestC59FixtureReceipt(t *testing.T) {
	ctx := t.Context()
	db, err := sql.Open("sqlite", ":memory:?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err = store.ApplyInitialMigration(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO schema_migrations VALUES(3,'stale',CURRENT_TIMESTAMP,0)"); err != nil {
		t.Fatal(err)
	}
	if migrateHTTP59(ctx, db, "sqlite") == nil || store.ReadableLedger59(ctx, db, "sqlite") {
		t.Fatal("partial fixture committed")
	}
	if _, err = db.ExecContext(ctx, "DELETE FROM schema_migrations WHERE version=3"); err != nil {
		t.Fatal(err)
	}
	if err = migrateHTTP59(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if store.VerifyMigration59(ctx, db, "sqlite") != nil {
		t.Fatal("unattested fixture")
	}
	if _, err = db.ExecContext(ctx, "UPDATE schema_migrations SET dirty=1 WHERE version=3"); err != nil {
		t.Fatal(err)
	}
	if !store.ReadableLedger59(ctx, db, "sqlite") || store.VerifyMigration59(ctx, db, "sqlite") == nil {
		t.Fatal("dirty readable fixture accepted")
	}
}

type fieldGrant59 struct {
	ID       string
	Port     int
	Approved bool
	Binding  [32]byte // independent, one-use field authorization digest
}
type fieldCleanup59 struct {
	Binding                                [32]byte
	Stopped, NoSocket, EmptyRoot, Released bool
}

func (g fieldGrant59) valid() bool {
	return gate59(g.ID, g.Port, g.Approved) && g.Binding != [32]byte{}
}
func (proof fieldCleanup59) valid(g fieldGrant59) bool {
	return g.valid() && g.Binding == proof.Binding && proof.Stopped && proof.NoSocket && proof.EmptyRoot && proof.Released
}

var errRecoveryIncomplete59 = errors.New("fixture recovery incomplete")

// Use the same receipt check on success and after a failed test. Do not
// propagate the reaper's potentially sensitive diagnostics to the test log.
func recoverField59(g fieldGrant59, reap func(context.Context, [32]byte) (fieldCleanup59, error)) (fieldCleanup59, error) {
	c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proof, err := callReaper59(c, g.Binding, reap)
	if err != nil || c.Err() != nil || !proof.valid(g) {
		return fieldCleanup59{}, errRecoveryIncomplete59
	}
	return proof, nil
}

// A callback panic may expose supervisor diagnostics. Cache a failure instead
// of allowing sync.Once to mark a failed reaper complete with a nil error.
func callReaper59(ctx context.Context, binding [32]byte, reap func(context.Context, [32]byte) (fieldCleanup59, error)) (proof fieldCleanup59, err error) {
	if reap == nil {
		return fieldCleanup59{}, errRecoveryIncomplete59
	}
	defer func() {
		if recover() != nil {
			proof, err = fieldCleanup59{}, errRecoveryIncomplete59
		}
	}()
	return reap(ctx, binding)
}

func TestC59ReaperFailure(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Approved: true, Binding: [32]byte{1}}
	for _, reap := range []func(context.Context, [32]byte) (fieldCleanup59, error){
		nil, func(context.Context, [32]byte) (fieldCleanup59, error) { panic("private recovery panic") },
	} {
		if proof, err := recoverField59(g, reap); err != errRecoveryIncomplete59 || proof != (fieldCleanup59{}) {
			t.Fatal("reaper failure accepted")
		}
	}
}

type boundedConnector59 struct {
	driver.Connector
	remaining atomic.Int32
}

func (b *boundedConnector59) Connect(ctx context.Context) (driver.Conn, error) {
	if !b.remaining.CompareAndSwap(1, 0) {
		return nil, errors.New("fixture reconnect refused")
	}
	return b.Connector.Connect(ctx)
}

const baseCluster59 = `SELECT pg_backend_pid(), current_database()=$1 AND current_user=$2
 AND session_user=current_user AND inet_server_port()=$3
 AND inet_client_addr()='127.0.0.1'::inet AND inet_server_addr()='127.0.0.1'::inet
 AND current_setting('server_version_num')::int=160016 AND NOT pg_is_in_recovery()
 AND current_schemas(false)=ARRAY['public']::name[] AND pg_my_temp_schema()=0
 AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=pg_roles.oid)
 AND has_schema_privilege('public','CREATE') AND has_schema_privilege('public','USAGE')
 AND NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND left(nspname,3)<>'pg_')
 FROM pg_roles WHERE rolname=current_user`

const emptyCluster59 = `SELECT pg_backend_pid(), ok
 AND NOT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_type WHERE typnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_event_trigger)
 AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND (backend_type IS NULL OR backend_type='client backend'))
 FROM (` + baseCluster59 + `) AS verified(pid,ok)`

type httpEvidence59 struct {
	Binding                  [32]byte
	Verified, Closed, Reaped bool
	Sample                   raceSample59
}

func (e httpEvidence59) checked(g fieldGrant59, concurrent bool) (httpEvidence59, error) {
	if !g.valid() || e.Binding != g.Binding || !e.Verified || !e.Closed || !e.Reaped ||
		(concurrent && !e.Sample.valid()) {
		return httpEvidence59{}, errRecoveryIncomplete59
	}
	return e, nil
}

func TestC59HTTPReceipt(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Approved: true, Binding: [32]byte{1}}
	e := httpEvidence59{Binding: g.Binding, Verified: true, Closed: true, Reaped: true}
	if got, err := e.checked(g, false); err != nil || got != e {
		t.Fatal("complete single-session proof refused")
	}
	if got, err := e.checked(g, true); err == nil || got != (httpEvidence59{}) {
		t.Fatal("missing race sample accepted")
	}
	e.Reaped = false
	for _, proof := range []httpEvidence59{{}, e} {
		for _, race := range []bool{false, true} {
			if got, err := proof.checked(g, race); err == nil || got != (httpEvidence59{}) {
				t.Fatal("incomplete cleanup returned evidence or no error")
			}
		}
	}
}

// Keep timings relative and exclude connection identities, fixture secrets
// and HTTP bodies. Cleanup has its own deadline after the DB is closed.
type raceSample59 struct {
	Connections, Peak                             int
	Status                                        [2]int
	Contention, Reconnect, Replay, Total, Cleanup time.Duration
}

func (s raceSample59) valid() bool {
	if s.Connections != 4 || s.Peak != 3 ||
		(s.Status != [2]int{201, 200} && s.Status != [2]int{200, 201}) ||
		s.Total <= 0 || s.Total > 30*time.Second || s.Cleanup <= 0 || s.Cleanup > 30*time.Second {
		return false
	}
	left := s.Total
	for _, elapsed := range []time.Duration{s.Contention, s.Reconnect, s.Replay} {
		if elapsed <= 0 || elapsed > left {
			return false
		}
		left -= elapsed
	}
	return true
}

func TestC59RaceSample(t *testing.T) {
	good := raceSample59{Connections: 4, Peak: 3, Status: [2]int{200, 201}, Contention: time.Second, Reconnect: time.Second, Replay: time.Second, Total: 3 * time.Second, Cleanup: 30 * time.Second}
	if !good.valid() {
		t.Fatal("valid sample rejected")
	}
	good.Status = [2]int{201, 200}
	if !good.valid() {
		t.Fatal("other completion order rejected")
	}
	for name, change := range map[string]func(*raceSample59){
		"missing":   func(s *raceSample59) { s.Connections-- },
		"peak":      func(s *raceSample59) { s.Peak++ },
		"duplicate": func(s *raceSample59) { s.Status[1] = 201 },
		"overlap":   func(s *raceSample59) { s.Contention = 0 },
		"reconnect": func(s *raceSample59) { s.Reconnect = -1 },
		"overflow":  func(s *raceSample59) { s.Replay = 1<<63 - 1 },
		"sum":       func(s *raceSample59) { s.Total-- },
		"deadline":  func(s *raceSample59) { s.Total = 31 * time.Second },
		"cleanup":   func(s *raceSample59) { s.Cleanup++ },
		"absent":    func(s *raceSample59) { s.Cleanup = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			change(&bad)
			if bad.valid() {
				t.Fatal("invalid race measurement accepted")
			}
		})
	}
}

// The independent supervisor must retain its own recovery path if the child
// exits abruptly. A matching callback receipt alone never authorizes a run.
type allocatedHTTP59 struct {
	grant     fieldGrant59
	cfg       *pgx.ConnConfig
	authorize func(fieldGrant59, int, int) bool
	reap      func(context.Context, [32]byte) (fieldCleanup59, error)
	taken     atomic.Bool
}

// Claim once, before connector validation. The caller defers cleanup even if
// the configuration or the separate concurrency allowance is refused.
func (a *allocatedHTTP59) claim() (func(context.Context, [32]byte) (fieldCleanup59, error), error) {
	if a == nil || !a.grant.valid() || a.reap == nil || !a.taken.CompareAndSwap(false, true) {
		return nil, errRecoveryIncomplete59
	}
	grant, reap := a.grant, a.reap
	var once sync.Once
	var proof fieldCleanup59
	var failure error
	return func(ctx context.Context, binding [32]byte) (fieldCleanup59, error) {
		if binding != grant.Binding || ctx == nil || ctx.Err() != nil {
			return fieldCleanup59{}, errRecoveryIncomplete59
		}
		once.Do(func() {
			p, err := callReaper59(ctx, binding, reap)
			if err != nil || ctx.Err() != nil || !p.valid(grant) {
				failure = errRecoveryIncomplete59
				return
			}
			proof = p
		})
		return proof, failure
	}, nil
}

// Entry for an already provisioned, dedicated field allocation only. The
// authority must consume the full ID, port and binding in a single operation.
// No ambient DSN, credentials or default provider is accepted by this test.
func runAllocatedHTTPRace59(t *testing.T, a *allocatedHTTP59) (result httpEvidence59, err error) {
	t.Helper()
	reap, err := a.claim()
	if err != nil {
		return httpEvidence59{}, err
	}
	grant, authorize := a.grant, a.authorize
	defer func() {
		if _, err := recoverField59(grant, reap); err != nil {
			t.Error(errRecoveryIncomplete59)
		}
		result, err = result.checked(grant, true)
		if t.Failed() || err != nil {
			result = httpEvidence59{}
			err = errRecoveryIncomplete59
			if !t.Failed() {
				t.Error("missing field evidence")
			}
		}
	}()
	run, err := bindHTTPRace59(grant, a.cfg, reap, func(binding [32]byte, peak, total int) bool {
		return binding == grant.Binding && peak == 3 && total == 4 && authorize != nil && authorize(grant, peak, total)
	})
	if err != nil {
		t.Fatal("isolated HTTP launcher refused")
	}
	return run(t), nil
}

func TestC59AllocationRecovery(t *testing.T) {
	for _, scenario := range []string{"clean", "foreign", "partial", "error", "panic"} {
		t.Run(scenario, func(t *testing.T) {
			g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Approved: true, Binding: [32]byte{1}}
			calls := 0
			a := &allocatedHTTP59{grant: g, reap: func(ctx context.Context, binding [32]byte) (fieldCleanup59, error) {
				calls++
				p := fieldCleanup59{Binding: binding, Stopped: true, EmptyRoot: true, NoSocket: true, Released: true}
				switch scenario {
				case "foreign":
					p.Binding[0]++
				case "partial":
					p.NoSocket = false
				case "panic":
					panic("private recovery panic")
				case "error":
					return p, errors.New("private recovery details")
				}
				return p, nil
			}}
			reap, err := a.claim()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.claim(); err == nil {
				t.Fatal("duplicate lease accepted")
			}
			if _, err := reap(t.Context(), [32]byte{2}); err == nil || calls != 0 {
				t.Fatal("foreign cleanup accepted")
			}
			// Simulate both the scenario defer and the outer launcher defer.
			for range 2 {
				proof, err := recoverField59(g, reap)
				if scenario == "clean" {
					if err != nil || !proof.valid(g) {
						t.Fatal("matching receipt rejected")
					}
				} else if err != errRecoveryIncomplete59 || proof != (fieldCleanup59{}) {
					t.Fatal("incomplete recovery accepted")
				}
			}
			if calls != 1 {
				t.Fatal("unexpected external recovery count")
			}
		})
	}
}

// runHTTPField59 requires an isolated launcher, fresh grant, pinned connector
// and external reaper. Never reuse the two-session scenario cluster or grant.
func runHTTPField59(t *testing.T, g fieldGrant59, connector driver.Connector, reap func(context.Context, [32]byte) (fieldCleanup59, error)) (httpEvidence59, error) {
	t.Helper()
	if !g.valid() || connector == nil || reap == nil {
		return httpEvidence59{}, errors.New("unapproved renewal HTTP fixture")
	}
	result := runHTTPScenario59(t, g, connector, reap, nil)
	if t.Failed() {
		return httpEvidence59{}, errRecoveryIncomplete59
	}
	return result.checked(g, false)
}

func TestC59HTTPUnallocated(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Binding: [32]byte{1}}
	reap := func(context.Context, [32]byte) (fieldCleanup59, error) {
		t.Fatal("unallocated fixture requested cleanup")
		return fieldCleanup59{}, errRecoveryIncomplete59
	}
	if proof, err := runHTTPField59(t, g, &boundedConnector59{}, reap); err == nil || proof != (httpEvidence59{}) {
		t.Fatal("unapproved single session accepted")
	}
	a := &allocatedHTTP59{grant: g, reap: reap, authorize: func(fieldGrant59, int, int) bool {
		t.Fatal("unapproved race requested authorization")
		return false
	}}
	if proof, err := runAllocatedHTTPRace59(t, a); err != errRecoveryIncomplete59 || proof != (httpEvidence59{}) || a.taken.Load() {
		t.Fatal("unapproved allocation consumed")
	}
}

// cfg must come from pgx.ParseConfig in the isolated launcher. Do not read
// DSNs, passwords or grant flags from test arguments or the ambient process.
func raceConnector59(g fieldGrant59, cfg *pgx.ConnConfig) (driver.Connector, error) {
	bad := errors.New("unbound renewal connector")
	if !g.valid() || cfg == nil || cfg.ConnString() == "" || cfg.Host != "127.0.0.1" ||
		int(cfg.Port) != g.Port || cfg.Database != g.ID || cfg.User != g.ID+"_runner" ||
		cfg.Password == "" || len(cfg.Fallbacks) != 0 {
		return nil, bad
	}
	for name, value := range cfg.RuntimeParams {
		switch name {
		case "application_name":
			if value != g.ID+"_runner" {
				return nil, bad
			}
		case "search_path":
			if value != "public" {
				return nil, bad
			}
		default:
			return nil, bad
		}
	}
	pinned := cfg.Copy()
	pinned.RuntimeParams = map[string]string{"search_path": "public", "application_name": g.ID + "_runner"}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(g.Port))
	pinned.ConnectTimeout = 3 * time.Second
	pinned.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != target {
			return nil, bad
		}
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp4", target)
	}
	return stdlib.GetConnector(*pinned), nil
}

// Build the runner once per allocation. The external authority must also
// consume the binding atomically across processes. The reaper remains the
// launcher's responsibility even when configuration or authorization fails.
func bindHTTPRace59(g fieldGrant59, cfg *pgx.ConnConfig, reap func(context.Context, [32]byte) (fieldCleanup59, error), authorize func([32]byte, int, int) bool) (func(*testing.T) httpEvidence59, error) {
	connector, err := raceConnector59(g, cfg)
	if err != nil || reap == nil || authorize == nil {
		return nil, errors.New("missing isolated renewal launcher")
	}
	var taken atomic.Bool
	return func(t *testing.T) httpEvidence59 {
		t.Helper()
		if !taken.CompareAndSwap(false, true) {
			t.Fatal("renewal launch already consumed")
		}
		return runHTTPRaceField59(t, g, connector, reap, authorize)
	}, nil
}

// Requires a separate grant for up to three simultaneous sessions, four
// physical connects in total. Never call using the single-session grant.
func runHTTPRaceField59(t *testing.T, g fieldGrant59, connector driver.Connector, reap func(context.Context, [32]byte) (fieldCleanup59, error), authorize func([32]byte, int, int) bool) httpEvidence59 {
	t.Helper()
	if !g.valid() || connector == nil || reap == nil || authorize == nil || !authorize(g.Binding, 3, 4) {
		t.Fatal("missing concurrent renewal grant")
	}
	return runHTTPScenario59(t, g, connector, reap, &raceFixture59{grant: g, connector: connector})
}

func runHTTPScenario59(t *testing.T, g fieldGrant59, connector driver.Connector, reap func(context.Context, [32]byte) (fieldCleanup59, error), race *raceFixture59) (result httpEvidence59) {
	t.Helper()
	if !g.valid() || connector == nil || reap == nil {
		t.Fatal("unapproved renewal HTTP fixture")
	}
	defer func() {
		start := time.Now()
		if _, err := recoverField59(g, reap); err != nil {
			result = httpEvidence59{}
			t.Error(err)
		} else if result.Verified && result.Closed && !t.Failed() {
			result.Reaped = true
			if race != nil {
				result.Sample.Cleanup = time.Since(start)
				if !result.Sample.valid() {
					result = httpEvidence59{}
					t.Error("invalid field measurement")
				}
			}
		} else {
			result = httpEvidence59{}
		}
	}()
	b := &boundedConnector59{Connector: connector}
	b.remaining.Store(1)
	db := sql.OpenDB(b)
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, ok := db.Driver().(*stdlib.Driver); !ok {
		t.Fatal("pgx only")
	}
	start := time.Now()
	c, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var ok bool
	var pid int
	if db.QueryRowContext(c, emptyCluster59, g.ID, g.ID+"_runner", g.Port).Scan(&pid, &ok) != nil || !ok || pid <= 0 {
		t.Fatal("unverified or nonempty HTTP fixture")
	}
	if store.ApplyInitialMigration(c, db, "pgx") != nil || store.CheckInitialMigration(c, db, "pgx") != nil {
		t.Fatal("HTTP fixture initial migration failed")
	}
	if err := migrateHTTP59(c, db, "pgx"); err != nil {
		t.Fatal("HTTP fixture ledger migration failed")
	}
	if race != nil {
		race.seen = map[int]bool{pid: true}
		if _, err := db.ExecContext(c, "CREATE TABLE public.c59_fixture_marker AS SELECT gen_random_uuid() AS token"); err != nil ||
			db.QueryRowContext(c, "SELECT token::text FROM public.c59_fixture_marker").Scan(&race.marker) != nil || race.marker == "" {
			t.Fatal("missing private database marker")
		}
	}
	checkHTTP59(t, c, "lost_response", db, race)
	const pinned = "SELECT pg_backend_pid()=$1 AND current_database()=$2 AND current_user=$3 AND session_user=current_user AND inet_server_port()=$4"
	if race != nil && (len(race.seen) != 4 || len(race.active) != 0) {
		t.Fatal("incomplete backend rotation")
	}
	if db.QueryRowContext(c, pinned, pid, g.ID, g.ID+"_runner", g.Port).Scan(&ok) != nil || !ok || c.Err() != nil || b.remaining.Load() != 0 {
		t.Fatal("HTTP fixture session changed")
	}
	if db.Close() != nil || db.Stats().OpenConnections != 0 {
		t.Fatal("HTTP fixture connections outstanding")
	}
	result = httpEvidence59{Binding: g.Binding, Verified: true, Closed: true}
	if race != nil {
		result.Sample = race.sample
		result.Sample.Total = time.Since(start)
		result.Sample.Connections = len(race.seen)
	}
	return result
}

type raceFixture59 struct {
	sample    raceSample59
	grant     fieldGrant59
	connector driver.Connector
	marker    string
	seen      map[int]bool
	active    map[*sql.DB]int
}

func (f *raceFixture59) fresh(t *testing.T, c context.Context) *sql.DB {
	t.Helper()
	b := &boundedConnector59{Connector: f.connector}
	b.remaining.Store(1)
	db := sql.OpenDB(b)
	db.SetMaxOpenConns(1)
	valid := false
	defer func() {
		if !valid {
			db.Close()
		}
	}()
	var pid int
	var ok bool
	g := f.grant
	if _, pgx := db.Driver().(*stdlib.Driver); !pgx ||
		db.QueryRowContext(c, baseCluster59, g.ID, g.ID+"_runner", g.Port).Scan(&pid, &ok) != nil ||
		!ok || pid <= 0 || f.seen[pid] || len(f.seen) >= 4 || b.remaining.Load() != 0 {
		t.Fatal("unverified or reused PostgreSQL session")
	}
	var token string
	if db.QueryRowContext(c, "SELECT token::text FROM public.c59_fixture_marker").Scan(&token) != nil ||
		token != f.marker || store.CheckInitialMigration(c, db, "pgx") != nil || store.VerifyMigration59(c, db, "pgx") != nil || !store.ReadableLedger59(c, db, "pgx") {
		t.Fatal("different renewal fixture")
	}
	if f.active == nil {
		f.active = make(map[*sql.DB]int)
	}
	f.seen[pid], f.active[db] = true, pid
	f.sample.Peak = max(f.sample.Peak, 1+len(f.active)) // coordinator stays connected
	valid = true
	return db
}

func (f *raceFixture59) finish(t *testing.T, c context.Context, db *sql.DB) {
	t.Helper()
	var pid int
	if db.QueryRowContext(c, "SELECT pg_backend_pid()").Scan(&pid) != nil || pid <= 0 || pid != f.active[db] ||
		db.Close() != nil || db.Stats().OpenConnections != 0 {
		t.Fatal("renewal backend changed or failed to close")
	}
	delete(f.active, db)
}

// Use a separate coordinator transaction to prove overlap. A start channel
// alone cannot distinguish simultaneous requests from sequential replays.
func (f *raceFixture59) contend(t *testing.T, ctx context.Context, db *sql.DB, lock int64, makeServer func(*sql.DB) *Server, req [2]*http.Request) string {
	t.Helper()
	left := f.fresh(t, ctx)
	defer left.Close()
	right := f.fresh(t, ctx)
	defer right.Close()
	servers := [2]*Server{makeServer(left), makeServer(right)}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal("cannot create lock coordinator")
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", lock); err != nil {
		t.Fatal("cannot acquire renewal lock")
	}
	done := make(chan int, 2)
	start := time.Now()
	for i, h := range servers {
		go func(h *Server, q *http.Request) {
			w := &brokenReply59{ResponseRecorder: httptest.NewRecorder()}
			h.ServeHTTP(w, q)
			if !w.tried || w.Body.Len() != 0 {
				done <- 0
				return
			}
			done <- w.Code
		}(h, req[i])
	}
	const waiting = `SELECT count(DISTINCT w.pid)=2 FROM pg_locks w JOIN pg_locks held
 ON (held.database,held.classid,held.objid,held.objsubid)=(w.database,w.classid,w.objid,w.objsubid)
 WHERE held.locktype='advisory' AND held.granted AND held.pid=pg_backend_pid()
 AND w.locktype='advisory' AND NOT w.granted AND w.pid IN ($1,$2)`
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	overlap := false
	for wait.Err() == nil {
		if tx.QueryRowContext(wait, waiting, f.active[left], f.active[right]).Scan(&overlap) != nil || overlap {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	released := tx.Rollback() == nil
	// The external launcher must also supervise and terminate the entire
	// test child if a handler or driver ignores cancellation during cleanup.
	var codes [2]int
	for i := range codes {
		select {
		case codes[i] = <-done:
		case <-ctx.Done():
			t.Fatal("renewal handlers failed to drain")
		}
	}
	a, b := codes[0], codes[1]
	f.sample.Contention = time.Since(start)
	f.sample.Status = codes
	if !released || !overlap || !((a == 201 && b == 200) || (a == 200 && b == 201)) {
		t.Fatalf("renewal overlap=%t release=%t status=%d,%d", overlap, released, a, b)
	}
	f.finish(t, ctx, left)
	f.finish(t, ctx, right)
	var id string
	if db.QueryRowContext(ctx, "SELECT enrollment_id FROM public.renewal_dedup").Scan(&id) != nil || id == "" {
		t.Fatal("missing concurrent renewal")
	}
	return id
}

func TestC59HTTPFieldGuard(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Binding: [32]byte{1}}
	if g.valid() {
		t.Fatal("authorization missing")
	}
	g.Approved = true
	proof := fieldCleanup59{Binding: g.Binding, Stopped: true, NoSocket: true, EmptyRoot: true, Released: true}
	if !proof.valid(g) {
		t.Fatal("matching proof rejected")
	}
	proof.Binding[0]++
	if proof.valid(g) {
		t.Fatal("foreign proof accepted")
	}
	b := &boundedConnector59{}
	if _, err := b.Connect(t.Context()); err == nil {
		t.Fatal("reconnect permitted")
	}
}

// No connection or credentials are loaded. A launcher without a parsed,
// grant-bound configuration cannot even submit an authorization request.
func TestC59RaceLauncherGuard(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Approved: true, Binding: [32]byte{1}}
	authorize := func([32]byte, int, int) bool {
		t.Fatal("invalid connector reached authority")
		return false
	}
	reap := func(context.Context, [32]byte) (fieldCleanup59, error) {
		t.Fatal("unstarted test requested cleanup")
		return fieldCleanup59{}, nil
	}
	raw := &pgx.ConnConfig{}
	raw.Host, raw.Port, raw.Database, raw.User = "127.0.0.1", uint16(g.Port), g.ID, g.ID+"_runner"
	for _, cfg := range []*pgx.ConnConfig{nil, raw} {
		if run, err := bindHTTPRace59(g, cfg, reap, authorize); err == nil || run != nil {
			t.Fatal("unparsed or missing connector accepted")
		}
	}
}

func TestC59ReopenLedger(t *testing.T) {
	ctx := t.Context()
	path := filepath.ToSlash(filepath.Join(t.TempDir(), "ledger.db"))
	open := func() *sql.DB {
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { db.Close() })
		return db
	}
	db := open()
	if store.ReadableLedger59(ctx, db, "sqlite") {
		t.Fatal("absent ledger accepted")
	}
	if _, err := db.ExecContext(ctx, "CREATE TABLE renewal_dedup(scope,payload,enrollment_id,created_at,tombstone)"); err != nil {
		t.Fatal(err)
	}
	if !store.ReadableLedger59(ctx, db, "sqlite") {
		t.Fatal("missing valid ledger")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if store.ReadableLedger59(ctx, db, "sqlite") {
		t.Fatal("closed connection accepted")
	}
	db = open()
	if !store.ReadableLedger59(ctx, db, "sqlite") {
		t.Fatal("reopen failed")
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE renewal_dedup RENAME COLUMN scope TO old_scope"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if store.ReadableLedger59(ctx, open(), "sqlite") {
		t.Fatal("schema drift accepted on reconnect")
	}
}
