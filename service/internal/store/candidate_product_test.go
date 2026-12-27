// SPDX-License-Identifier: MPL-2.0
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	r "github.com/anothel/anopki/service/internal/c59"
	"github.com/anothel/anopki/service/internal/domain"
)

const action59 = "certificate.renewal_requested"

var errBad59 = errors.New("invalid isolated renewal fixture")

// Synthetic validated input only. Reuse the real repository methods, including
// the audit-chain append and outbox insert, under one SQLStore.WithinTx.
func effects59(c context.Context, repo Repository, req r.Request, at time.Time) (string, error) {
	cert, e := repo.GetCertificate(c, req.CertificateID)
	if e != nil {
		return "", e
	}
	if cert.Status != domain.CertificateValid || !req.Authorized || !req.PolicyValid {
		return "", errBad59
	}
	enrollment := domain.Enrollment{ID: "c59-new", IdentityID: cert.IdentityID, IssuerID: cert.IssuerID, CertificateProfileID: cert.CertificateProfileID, SourceCertificateID: cert.ID, CSRPEM: req.CSRPEM, RequestedNotAfter: req.RequestedNotAfter, RequestedSubject: cert.Subject, Status: domain.EnrollmentPending, CreatedAt: at, UpdatedAt: at}
	if e = repo.CreateEnrollment(c, enrollment); e != nil {
		return "", e
	}
	meta := `{"certificate_id":"c59-cert","enrollment_id":"c59-new"}`
	event := domain.AuditEvent{ID: "c59-event", Actor: req.CredentialID, Action: action59, ResourceType: "enrollment", ResourceID: enrollment.ID, MetadataJSON: meta, CreatedAt: at}
	if e = repo.CreateAuditEvent(c, event); e != nil {
		return "", e
	}
	msg := domain.OutboxMessage{ID: "c59-msg", Type: action59, PayloadJSON: meta, Status: domain.OutboxPending, MaxAttempts: 5, AvailableAt: at, CreatedAt: at, UpdatedAt: at}
	if e = repo.CreateOutboxMessage(c, msg); e != nil {
		return "", e
	}
	return enrollment.ID, nil
}
func fixture59(at time.Time) r.Request {
	return r.Request{CredentialID: "c59-owner", CertificateID: "c59-cert", CSRPEM: "fixture-only", RequestedNotAfter: at.Add(72 * time.Hour), Keys: []string{"fixed-c59-lab-key"}, Authorized: true, PolicyValid: true}
}
func read59(c context.Context, repo Repository, id string, req r.Request) error {
	row, e := repo.GetEnrollment(c, id)
	if e != nil {
		return e
	}
	if row.ID != "c59-new" || row.SourceCertificateID != req.CertificateID || row.CSRPEM != req.CSRPEM || !row.RequestedNotAfter.Equal(req.RequestedNotAfter) {
		return errBad59
	}
	return nil
}
func counts59(c context.Context, db sqlExecutor, n int) error {
	for _, q := range []string{"SELECT count(*) FROM enrollments WHERE source_certificate_id='c59-cert'", "SELECT count(*) FROM audit_events WHERE resource_id='c59-new'", "SELECT count(*) FROM outbox_messages WHERE id='c59-msg'"} {
		var got int
		if e := db.QueryRowContext(c, q).Scan(&got); e != nil || got != n {
			return errBad59
		}
	}
	return nil
}
func TestC59ProductWrites(t *testing.T) {
	c := t.Context()
	at := time.Now().UTC().Truncate(time.Second)
	db, s := newTestSQLiteDBRepository(t)
	seedEnrollmentParents(t, s, "c59-identity", "c59-issuer", "c59-profile", "c59-old", at)
	cert := domain.Certificate{ID: "c59-cert", IdentityID: "c59-identity", IssuerID: "c59-issuer", CertificateProfileID: "c59-profile", EnrollmentID: "c59-old", SerialNumber: "59", Subject: "CN=c59", Status: domain.CertificateValid, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), CreatedAt: at, UpdatedAt: at}
	if e := s.CreateCertificate(c, cert); e != nil {
		t.Fatal(e)
	}
	req := fixture59(at)
	abort := errors.New("injected after all writes")
	run := func(fail bool) error {
		return s.WithinTx(c, func(repo Repository) error {
			id, e := effects59(c, repo, req, at)
			if e != nil {
				return e
			}
			if e = read59(c, repo, id, req); e != nil {
				return e
			}
			if fail {
				return abort
			}
			return nil
		})
	}
	if e := run(true); e != abort {
		t.Fatal("rollback injection not reached", e)
	}
	if e := counts59(c, db, 0); e != nil {
		t.Fatal(e)
	}
	if e := run(false); e != nil {
		t.Fatal(e)
	}
	if e := counts59(c, db, 1); e != nil {
		t.Fatal(e)
	}
	if e := read59(c, s, "c59-new", req); e != nil {
		t.Fatal(e)
	}
	if chain, e := s.VerifyAuditChain(c); e != nil || !chain.Valid || chain.EventCount != 1 {
		t.Fatal("audit chain invalid")
	}
}

func gate59(id string, port int, approved bool) bool {
	return approved && regexp.MustCompile("^c59_[a-f0-9]{16}$").MatchString(id) && port >= 1024 && port <= 65535
}

var errInjectedPG59 = errors.New("fixture reply discarded after confirmed commit")

func commitResult59(err error, discard bool) error {
	if err != nil {
		return err
	}
	if discard {
		return errInjectedPG59
	}
	return nil
}

func TestC59CommitResult(t *testing.T) {
	for _, failure := range []error{context.DeadlineExceeded, context.Canceled, sql.ErrTxDone} {
		if commitResult59(failure, true) != failure {
			t.Fatal("commit failure hidden")
		}
	}
	if commitResult59(nil, false) != nil || commitResult59(nil, true) != errInjectedPG59 {
		t.Fatal("invalid injection")
	}
}

func TestC59FieldGate(t *testing.T) {
	id := "c59_0123456789abcdef"
	if !gate59(id, 5555, true) || gate59(id, 5555, false) || gate59("postgres", 5555, true) || gate59(id, 0, true) || gate59(id, 65536, true) {
		t.Fatal("gate")
	}
}

const migration59 = PostgresLedgerDDL59

// A blocking PID alone cannot distinguish a scope lock from a row or DDL lock.
// Verify both halves of the single bigint lock key on the waiting backend.
const waiting59 = `SELECT EXISTS(
 SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory'
 AND mode='ExclusiveLock' AND NOT granted AND objsubid=1
 AND CAST(classid AS bigint)=$2 AND CAST(objid AS bigint)=$3)`

func scopeWait59(c context.Context, ex sqlExecutor, pid int, scope r.Scope) (bool, error) {
	var waiting bool
	e := ex.QueryRowContext(c, waiting59, pid, int64(binary.BigEndian.Uint32(scope[:4])), int64(binary.BigEndian.Uint32(scope[4:8]))).Scan(&waiting)
	return waiting, e
}

func TestC59ScopeWait(t *testing.T) {
	db, _ := newTestSQLiteDBRepository(t)
	c := t.Context()
	conn, err := db.Conn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(c, "CREATE TEMP TABLE pg_locks(pid,locktype,mode,granted,objsubid,classid,objid)"); err != nil {
		t.Fatal(err)
	}
	scope := r.Scope{0xff, 0xff, 0xff, 0xff, 0x80, 0, 0, 1}
	for _, change := range []string{"pid=2", "locktype='relation'", "mode='ShareLock'", "granted=1", "objsubid=2", "classid=1", "objid=1", ""} {
		if _, err := conn.ExecContext(c, "DELETE FROM pg_locks"); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(c, "INSERT INTO pg_locks VALUES(1,'advisory','ExclusiveLock',0,1,4294967295,2147483649)"); err != nil {
			t.Fatal(err)
		}
		if change != "" {
			if _, err := conn.ExecContext(c, "UPDATE pg_locks SET "+change); err != nil {
				t.Fatal(err)
			}
		}
		if waiting, err := scopeWait59(c, conn, 1, scope); err != nil || waiting != (change == "") {
			t.Fatalf("lock predicate mismatch %q: %v", change, err)
		}
	}
}

// The runner supplies an authenticated, bound pgx connector and an independent
// cluster reaper. This is never registered as an ambient integration test.
// The reaper owns only the disposable fixture and must confirm process and
// socket removal, empty root, and release of the dedicated slot.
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
type fieldEvidence59 struct {
	Binding                                                                        [32]byte
	Sessions, Mappings, Enrollments, Audit, Outbox                                 int
	MigrationRolledBack, MigrationVisible, ScopeBlocked, Replay, Recovered, Closed bool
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
	proof, err := reap(c, g.Binding)
	if err != nil || c.Err() != nil || !proof.valid(g) {
		return fieldCleanup59{}, errRecoveryIncomplete59
	}
	return proof, nil
}

func (e fieldEvidence59) complete(g fieldGrant59, proof fieldCleanup59) bool {
	return proof.valid(g) &&
		e == (fieldEvidence59{Binding: g.Binding, Sessions: 2, Mappings: 1, Enrollments: 1, Audit: 1, Outbox: 1, MigrationRolledBack: true, MigrationVisible: true, ScopeBlocked: true, Replay: true, Recovered: true, Closed: true})
}

// Never let database/sql silently reconnect to another backend between
// preflight and ApplyInitialMigration. A failed dial consumes its budget.
type boundedConnector59 struct {
	driver.Connector
	remaining atomic.Int32
}

func (b *boundedConnector59) Connect(ctx context.Context) (driver.Conn, error) {
	if !b.remaining.CompareAndSwap(1, 0) {
		return nil, errBad59
	}
	return b.Connector.Connect(ctx)
}

const emptyCluster59 = `SELECT pg_backend_pid(), current_database()=$1 AND current_user=$2
 AND session_user=current_user AND inet_server_port()=$3
 AND inet_client_addr()='127.0.0.1'::inet AND inet_server_addr()='127.0.0.1'::inet
 AND current_setting('server_version_num')::int=160016 AND NOT pg_is_in_recovery()
 AND current_schemas(false)=ARRAY['public']::name[] AND pg_my_temp_schema()=0
 AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 AND NOT EXISTS(SELECT 1 FROM pg_database WHERE datname=current_database() AND datdba=pg_roles.oid)
 AND has_schema_privilege('public','CREATE') AND has_schema_privilege('public','USAGE')
 AND NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname NOT IN ('public','information_schema') AND left(nspname,3)<>'pg_')
 AND NOT EXISTS(SELECT 1 FROM pg_class WHERE relnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_proc WHERE pronamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_type WHERE typnamespace='public'::regnamespace)
 AND NOT EXISTS(SELECT 1 FROM pg_event_trigger)
 AND NOT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND (backend_type IS NULL OR backend_type='client backend'))
 FROM pg_roles WHERE rolname=current_user`

func seedField59(c context.Context, repo Repository, at time.Time) error {
	const owner = "c59-owner"
	cert := domain.Certificate{ID: "c59-cert", IdentityID: "c59-identity", IssuerID: "c59-issuer", CertificateProfileID: "c59-profile", EnrollmentID: "c59-old", SerialNumber: "59", Subject: "CN=c59", Status: domain.CertificateValid, NotBefore: at.Add(-time.Hour), NotAfter: at.Add(time.Hour), CreatedAt: at, UpdatedAt: at}
	if err := repo.CreateIdentity(c, domain.Identity{ID: cert.IdentityID, Type: domain.IdentityService, Name: cert.IdentityID, Status: domain.IdentityActive, CreatedAt: at, UpdatedAt: at}); err != nil {
		return errBad59
	}
	if err := repo.CreateIssuer(c, domain.Issuer{ID: cert.IssuerID, Name: cert.IssuerID, Kind: domain.IssuerIntermediateCA, Status: domain.IssuerActive, CertificatePEM: "fixture-only", KeyRef: "fixture-only", CreatedAt: at, UpdatedAt: at}); err != nil {
		return errBad59
	}
	if err := repo.CreateCertificateProfile(c, domain.CertificateProfile{ID: cert.CertificateProfileID, Name: cert.CertificateProfileID, IssuerID: cert.IssuerID, ValidityPeriodSeconds: 604800, CreatedAt: at, UpdatedAt: at}); err != nil {
		return errBad59
	}
	if err := repo.CreateEnrollment(c, domain.Enrollment{ID: cert.EnrollmentID, IdentityID: cert.IdentityID, IssuerID: cert.IssuerID, CertificateProfileID: cert.CertificateProfileID, Status: domain.EnrollmentApproved, CreatedAt: at, UpdatedAt: at}); err != nil {
		return errBad59
	}
	if err := repo.CreateCertificate(c, cert); err != nil {
		return errBad59
	}
	// Non-hash placeholder: no usable token is generated.
	if err := repo.CreateAPIKey(c, domain.APIKey{ID: owner, Name: owner, Actor: owner, Status: domain.APIKeyActive, TokenHash: "not-a-token-hash", Scopes: []domain.APIKeyScope{domain.APIKeyScopeWrite}, ExpiresAt: at.Add(10 * time.Minute), CreatedAt: at, UpdatedAt: at}); err != nil {
		return errBad59
	}
	return nil
}
func runField59(t *testing.T, g fieldGrant59, connector driver.Connector, reap func(context.Context, [32]byte) (fieldCleanup59, error)) (fieldEvidence59, error) {
	t.Helper()
	if !g.valid() || connector == nil || reap == nil {
		return fieldEvidence59{}, errBad59
	}
	cleaned := false
	cleanup := func() (fieldCleanup59, error) {
		cleaned = true
		return recoverField59(g, reap)
	}
	defer func() {
		if !cleaned {
			if _, err := cleanup(); err != nil {
				t.Error(err)
			}
		}
	}()
	b := &boundedConnector59{Connector: connector}
	b.remaining.Store(1)
	db := sql.OpenDB(b)
	defer db.Close()
	db.SetMaxOpenConns(1)
	if !NewSQLStore(db).postgres {
		t.Fatal("pgx only")
	}
	c, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var ok bool
	var pid int
	if db.QueryRowContext(c, emptyCluster59, g.ID, g.ID+"_runner", g.Port).Scan(&pid, &ok) != nil || !ok || pid <= 0 {
		t.Fatal("unverified or nonempty fixture")
	}
	if ApplyInitialMigration(c, db, "pgx") != nil || CheckInitialMigration(c, db, "pgx") != nil {
		t.Fatal("initial migration failed")
	}
	at := time.Now().UTC().Truncate(time.Second)
	if NewSQLStore(db).WithinTx(c, func(repo Repository) error { return seedField59(c, repo, at) }) != nil {
		t.Fatal("fixture seed failed")
	}
	evidence := observe59(t, db, g, pid, b)
	if db.Close() != nil || db.Stats().OpenConnections != 0 {
		t.Fatal("fixture connections outstanding")
	}
	evidence.Closed = true
	proof, err := cleanup()
	if err != nil {
		t.Fatal(err)
	}
	if !evidence.complete(g, proof) {
		t.Fatal("fixture evidence not accepted")
	}
	return evidence, nil
}

func TestC59StoreUnallocated(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 15432, Binding: [32]byte{1}}
	reap := func(context.Context, [32]byte) (fieldCleanup59, error) {
		t.Fatal("unallocated fixture requested cleanup")
		return fieldCleanup59{}, errRecoveryIncomplete59
	}
	if proof, err := runField59(t, g, &boundedConnector59{}, reap); err != errBad59 || proof != (fieldEvidence59{}) {
		t.Fatal("unapproved store fixture accepted")
	}
}

func TestC59FieldSeed(t *testing.T) {
	c := t.Context()
	db, s := newTestSQLiteDBRepository(t)
	at := time.Now().UTC().Truncate(time.Second)
	abort := errors.New("seed rollback")
	if err := s.WithinTx(c, func(repo Repository) error {
		if e := seedField59(c, repo, at); e != nil {
			return e
		}
		return abort
	}); err != abort {
		t.Fatal("rollback unavailable")
	}
	if err := s.WithinTx(c, func(repo Repository) error { return seedField59(c, repo, at) }); err != nil {
		t.Fatal(err)
	}
	if err := s.WithinTx(c, func(repo Repository) error { return seedField59(c, repo, at) }); err == nil {
		t.Fatal("duplicate fixture accepted")
	}
	key, e := s.GetAPIKey(c, "c59-owner")
	if e != nil || key.Status != domain.APIKeyActive || !key.ExpiresAt.After(at) {
		t.Fatal("synthetic owner unavailable")
	}
	cert, e := s.GetCertificate(c, "c59-cert")
	if e != nil || cert.CertificateProfileID != "c59-profile" || counts59(c, db, 0) != nil {
		t.Fatal("fixture mismatch")
	}
}
func TestC59FieldEvidence(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 5543, Approved: true, Binding: [32]byte{1}}
	proof := fieldCleanup59{g.Binding, true, true, true, true}
	e := fieldEvidence59{g.Binding, 2, 1, 1, 1, 1, true, true, true, true, true, true}
	if !e.complete(g, proof) {
		t.Fatal("control")
	}
	for i := 0; i < 12; i++ {
		x, p, a := e, proof, g
		switch i {
		case 0:
			x.Sessions = 1
		case 1:
			x.Mappings = 2
		case 2:
			x.MigrationVisible = false
		case 3:
			x.ScopeBlocked = false
		case 4:
			x.Closed = false
		case 5:
			p.Stopped = false
		case 6:
			p.Binding = [32]byte{2}
		case 7:
			p.NoSocket = false
		case 8:
			p.EmptyRoot = false
		case 9:
			p.Released = false
		case 10:
			a.Approved = false
		case 11:
			a.Binding = [32]byte{}
		}
		if x.complete(a, p) {
			t.Fatal("incomplete proof accepted", i)
		}
	}
}
func TestC59FailureCleanup(t *testing.T) {
	g := fieldGrant59{ID: "c59_0123456789abcdef", Port: 5543, Approved: true, Binding: [32]byte{1}}
	for _, mode := range []string{"binding", "stopped", "socket", "root", "released", "error", "ok"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			proof, err := recoverField59(g, func(c context.Context, binding [32]byte) (fieldCleanup59, error) {
				calls++
				if _, bounded := c.Deadline(); !bounded || c.Err() != nil || binding != g.Binding {
					t.Fatal("reaper input")
				}
				p := fieldCleanup59{binding, true, true, true, true}
				switch mode {
				case "binding":
					p.Binding[0]++
				case "stopped":
					p.Stopped = false
				case "socket":
					p.NoSocket = false
				case "root":
					p.EmptyRoot = false
				case "released":
					p.Released = false
				case "error":
					return p, errors.New("private reaper detail")
				}
				return p, nil
			})
			if calls != 1 {
				t.Fatal("unexpected reaping count")
			}
			if mode == "ok" {
				if err != nil || !proof.valid(g) {
					t.Fatal("valid recovery rejected")
				}
			} else if err != errRecoveryIncomplete59 || proof != (fieldCleanup59{}) {
				t.Fatal("invalid recovery not isolated")
			}
		})
	}
}
func TestC59FieldDialBudget(t *testing.T) {
	b := &boundedConnector59{Connector: &pgTrace59{}}
	for _, allow := range []bool{false, true, false, true, false} {
		if allow {
			b.remaining.Store(1)
		}
		_, err := b.Connect(t.Context())
		if (err == nil) != allow {
			t.Fatal("unexpected connection budget")
		}
	}
}

func observe59(t *testing.T, db *sql.DB, g fieldGrant59, original int, b *boundedConnector59) fieldEvidence59 {
	id, port, approved := g.ID, g.Port, g.Approved
	t.Helper()
	if !gate59(id, port, approved) || db == nil {
		t.Fatal("no authorized disposable DB")
	}
	if !NewSQLStore(db).postgres {
		t.Fatal("pgx required")
	}
	c, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	db.SetMaxOpenConns(2)
	var conns [2]*sql.Conn
	var pid [2]int
	for i := range conns {
		if i == 1 {
			b.remaining.Store(1)
		}
		conn, e := db.Conn(c)
		if e != nil {
			t.Fatal("pool unavailable")
		}
		defer conn.Close()
		conns[i] = conn
		if e = conn.QueryRowContext(c, "SELECT pg_backend_pid()").Scan(&pid[i]); e != nil || pid[i] <= 0 {
			t.Fatal("backend unavailable")
		}
	}
	if pid[0] != original || pid[0] == pid[1] {
		t.Fatal("distinct backends required")
	}
	const verify = `SELECT pg_backend_pid()=$4 AND current_database()=$1 AND session_user=current_user AND current_user=$2
 AND current_setting('server_version_num')::int =160016
 AND NOT pg_is_in_recovery() AND current_schema()='public' AND current_schemas(false)=ARRAY['public']::name[]
 AND pg_my_temp_schema()=0 AND inet_client_addr()='127.0.0.1'::inet AND inet_server_addr()='127.0.0.1'::inet AND inet_server_port()=$3
 AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
 AND NOT EXISTS(SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
 AND (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid IN ($4,$5))=2
 AND NOT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid NOT IN ($4,$5)
 AND (backend_type IS NULL OR backend_type='client backend'))
 FROM pg_roles WHERE rolname=current_user`
	probe := func(ex sqlExecutor, i int) error {
		var ok bool
		if e := ex.QueryRowContext(c, verify, id, id+"_runner", port, pid[i], pid[1-i]).Scan(&ok); e != nil || !ok {
			return errBad59
		}
		return nil
	}
	for i, conn := range conns {
		if probe(conn, i) != nil {
			t.Fatal("fixture rejected")
		}
	}
	at := time.Now().UTC().Truncate(time.Second)
	req := fixture59(at)
	validate := func(repo Repository) error {
		key, e := repo.GetAPIKey(c, req.CredentialID)
		if e != nil || key.ID != req.CredentialID || key.Status != domain.APIKeyActive || (!key.ExpiresAt.IsZero() && !key.ExpiresAt.After(time.Now())) {
			return errBad59
		}
		cert, e := repo.GetCertificate(c, req.CertificateID)
		if e != nil || cert.Status != domain.CertificateValid || !cert.NotAfter.After(time.Now()) || cert.EnrollmentID != "c59-old" {
			return errBad59
		}
		return nil
	}
	// Apply the reviewed fixture migration once, inside the verified transaction.
	migrate := func(commit bool) error {
		tx, e := conns[0].BeginTx(c, nil)
		if e != nil {
			return e
		}
		defer tx.Rollback()
		var clean bool
		if probe(tx, 0) != nil || counts59(c, tx, 0) != nil || validate(sqlRepository{exec: tx, postgres: true}) != nil {
			return errBad59
		}
		if e = tx.QueryRowContext(c, `SELECT to_regclass('public.renewal_dedup') IS NULL AND NOT EXISTS(SELECT 1 FROM audit_events) AND NOT EXISTS(SELECT 1 FROM outbox_messages)`).Scan(&clean); e != nil || !clean {
			return errBad59
		}
		if _, e = tx.ExecContext(c, migration59); e != nil {
			return e
		}
		if e = insertSchemaMigration(c, tx, "pgx", 3, migrationChecksum([]byte(migration59)), false); e != nil {
			return e
		}
		if e = verifyMigration59(c, tx, "pgx"); e != nil {
			return e
		}
		if !commit {
			for _, change := range []string{
				"ALTER COLUMN tombstone SET DEFAULT TRUE",
				"ALTER COLUMN tombstone DROP DEFAULT",
				"ALTER COLUMN created_at TYPE TEXT USING created_at::text",
				"ALTER COLUMN payload DROP NOT NULL",
				"DROP CONSTRAINT renewal_dedup_enrollment_id_fkey, ADD FOREIGN KEY (enrollment_id) REFERENCES public.enrollments(id) ON DELETE CASCADE",
				"DROP CONSTRAINT renewal_dedup_enrollment_id_fkey, ADD FOREIGN KEY (enrollment_id) REFERENCES public.enrollments(id) ON UPDATE CASCADE",
			} {
				if _, e = tx.ExecContext(c, "SAVEPOINT drift59"); e != nil {
					return e
				}
				if _, e = tx.ExecContext(c, "ALTER TABLE public.renewal_dedup "+change); e != nil {
					return e
				}
				if verifyMigration59(c, tx, "pgx") == nil {
					return errBad59
				}
				if _, e = tx.ExecContext(c, "ROLLBACK TO drift59; RELEASE drift59"); e != nil {
					return e
				}
			}
			if e = verifyMigration59(c, tx, "pgx"); e != nil {
				return e
			}
			return tx.Rollback()
		}
		return tx.Commit()
	}
	for _, commit := range []bool{false, true} {
		var visible, receipt bool
		const visibility = `SELECT to_regclass('public.renewal_dedup') IS NOT NULL,
 EXISTS(SELECT 1 FROM public.schema_migrations WHERE version=3)`
		if migrate(commit) != nil || conns[1].QueryRowContext(c, visibility).Scan(&visible, &receipt) != nil ||
			visible != commit || receipt != commit || (verifyMigration59(c, conns[1], "pgx") == nil) != commit {
			t.Fatal("fixture migration visibility mismatch")
		}
	}
	expected := r.Decide(req, at, func(r.Scope) (*r.Record, bool) { return nil, true })
	if expected.Action != r.Create {
		t.Fatal("invalid renewal fixture")
	}
	type result struct {
		a  r.Action
		id string
		e  error
	}
	ready := make(chan struct{})
	run := func(i int, hold bool) result {
		tx, e := conns[i].BeginTx(c, nil)
		if e != nil {
			return result{e: e}
		}
		defer tx.Rollback()
		if probe(tx, i) != nil {
			return result{e: errBad59}
		}
		repo := sqlRepository{exec: tx, postgres: true}
		check := func(context.Context) error { return validate(repo) }
		create := func(context.Context) (string, error) { return effects59(c, repo, req, at) }
		read := func(_ context.Context, k string) error { return read59(c, repo, k, req) }
		a, k, e := WithinRenewal59(c, repo, req, time.Now, check, create, read)
		if e != nil {
			return result{e: e}
		}
		if hold {
			if a != r.Create {
				return result{e: errBad59}
			}
			close(ready)
			// Prove actual lock contention before committing the winning transaction.
			for {
				var blocked bool
				if e = tx.QueryRowContext(c, "SELECT $1::int=ANY(pg_blocking_pids($2))", pid[0], pid[1]).Scan(&blocked); e != nil {
					return result{e: e}
				}
				if blocked {
					if waiting, err := scopeWait59(c, tx, pid[1], expected.Scope); err != nil || !waiting {
						return result{e: errBad59}
					}
					break
				}
				select {
				case <-c.Done():
					return result{e: c.Err()}
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		if e = commitResult59(tx.Commit(), hold); e != nil {
			return result{a: r.Reconcile, e: e}
		}
		return result{a, k, nil}
	}
	// Acquire the winner's scoped lock before starting the competing request.
	done := make(chan result, 1)
	go func() { done <- run(0, true) }()
	select {
	case <-ready:
	case <-done:
		t.Fatal("winner failed before commit")
	case <-c.Done():
		t.Fatal("fixture timed out")
	}
	second := run(1, false)
	first := <-done
	if first.a != r.Reconcile || first.id != "" || first.e != errInjectedPG59 || second.a != r.Replay || second.id != "c59-new" || second.e != nil {
		t.Fatal("concurrency or lost reply failed")
	}
	retry := run(0, false)
	if retry != second || counts59(c, conns[0], 1) != nil {
		t.Fatal("retry did not resolve to unique enrollment")
	}
	var ok bool
	if e := conns[0].QueryRowContext(c, "SELECT count(*)=1 AND bool_and(enrollment_id='c59-new' AND scope=$1 AND payload=$2 AND NOT tombstone) FROM public.renewal_dedup", expected.Scope[:], expected.Payload[:]).Scan(&ok); e != nil || !ok {
		t.Fatal("ledger mismatch")
	}
	tx, e := conns[0].BeginTx(c, nil)
	if e != nil {
		t.Fatal("audit unavailable")
	}
	defer tx.Rollback()
	if probe(tx, 0) != nil {
		t.Fatal("fixture changed")
	}
	report, e := (sqlRepository{exec: tx, postgres: true}).VerifyAuditChain(c)
	if e != nil || !report.Valid || report.EventCount != 1 {
		t.Fatal("audit mismatch")
	}
	if tx.Rollback() != nil {
		t.Fatal("audit release failed")
	}
	return fieldEvidence59{Binding: g.Binding, Sessions: len(pid), Mappings: 1, Enrollments: 1, Audit: int(report.EventCount), Outbox: 1, MigrationRolledBack: true, MigrationVisible: true, ScopeBlocked: true, Replay: second.a == r.Replay, Recovered: retry == second}
}
