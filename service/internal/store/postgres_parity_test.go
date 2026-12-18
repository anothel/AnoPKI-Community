// SPDX-License-Identifier: MPL-2.0
package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/anothel/anopki/service/internal/domain"
)

func TestPostgresIntegrationRepositoryParity(t *testing.T) {
	tests := []struct {
		name string
		run  func(*testing.T, Repository)
	}{
		{name: "lifecycle_identity_policy", run: testIdentityPolicyFieldsRoundTrip},
		{name: "lifecycle_duplicate_certificate_keys", run: testRejectsDuplicateCertificateFinalizationKeys},
		{name: "lifecycle_issuance_attempts", run: testIssuanceAttempts},
		{name: "outbox_jobs", run: testOutboxAndJobAttempts},
		{name: "outbox_retry_metadata", run: testOutboxRetryMetadata},
		{name: "outbox_lease_recovery", run: testOutboxLeaseRecovery},
		{name: "outbox_conditional_lease_update", run: testOutboxConditionalLeaseUpdate},
		{name: "webhook_delivery_tracking", run: testWebhookDeliveryTracking},
		{name: "audit_query_retention", run: testAuditEventQueryAndRetention},
		{name: "audit_integrity_chain", run: testAuditIntegrityAppendCheckpointAndPrune},
		{name: "certificate_profile_issuer_transition", run: testCertificateProfileIssuerConditionalUpdate},
		{name: "nested_transactions", run: testNestedWithinTxUsesSameTransaction},
		{name: "acme_state", run: testACMEState},
		{name: "revocation_reason", run: testRevocationReasonRoundTrip},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.run(t, newPostgresTestRepository(t))
		})
	}
}

func newPostgresTestRepository(t *testing.T) Repository {
	t.Helper()
	db, _ := NewPostgresTestDatabase(t)
	return NewSQLStore(db)
}

// NewPostgresTestDatabase resets public and migrates the disposable test database.
func NewPostgresTestDatabase(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("ANOPKI_POSTGRES_TEST_DSN"))
	if dsn == "" {
		t.Skip("set ANOPKI_POSTGRES_TEST_DSN to run PostgreSQL repository parity integration tests")
	}

	ctx := context.Background()
	db := openPostgresTestDB(t, dsn)
	resetPostgresTestSchema(t, ctx, db)
	if err := ApplyInitialMigration(ctx, db, "pgx"); err != nil {
		t.Fatalf("ApplyInitialMigration returned error: %v", err)
	}
	if err := CheckInitialMigration(ctx, db, "pgx"); err != nil {
		t.Fatalf("CheckInitialMigration returned error: %v", err)
	}
	return db, dsn
}

func openPostgresTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("open disposable PostgreSQL test database failed")
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	return db
}

func resetPostgresTestSchema(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	if _, err := db.ExecContext(ctx, `DROP SCHEMA IF EXISTS public CASCADE`); err != nil {
		t.Fatalf("drop postgres test schema: %v", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE SCHEMA public`); err != nil {
		t.Fatalf("create postgres test schema: %v", err)
	}
}

func TestPostgresAuditTimestampRoundTrip(t *testing.T) {
	ctx := context.Background()
	db, dsn := NewPostgresTestDatabase(t)
	repo := NewSQLStore(db)
	prior := time.Date(2026, time.January, 2, 3, 4, 5, 123456000, time.UTC)
	priorEvent := testAuditEvent("prior", "system", "api_key.created", "api_key", "prior", prior)
	if err := repo.CreateAuditEvent(ctx, priorEvent); err != nil {
		t.Fatalf("append microsecond-aligned event: %v", err)
	}
	original, err := repo.ListAuditEvents(ctx)
	if err != nil || len(original) != 1 || !original[0].CreatedAt.Equal(prior) {
		t.Fatalf("read prior event before append: %d events, %v", len(original), err)
	}

	fractional := []time.Time{prior.Add(time.Second + 123*time.Nanosecond), prior.Add(2*time.Second + 789*time.Nanosecond)}
	for i, id := range []string{"fractional-one", "fractional-two"} {
		event := testAuditEvent(id, "system", "api_key.created", "api_key", id, fractional[i])
		if err := repo.CreateAuditEvent(ctx, event); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
	beforeReopen, err := repo.ListAuditEvents(ctx)
	if err != nil || len(beforeReopen) != 3 {
		t.Fatalf("read chain before reopen: %d events, %v", len(beforeReopen), err)
	}
	if !reflect.DeepEqual(beforeReopen[0], original[0]) {
		t.Fatal("append changed the existing microsecond-aligned event")
	}
	for i, input := range fractional {
		previous, current := beforeReopen[i], beforeReopen[i+1]
		if !current.CreatedAt.Equal(input.Truncate(time.Microsecond)) || current.PreviousEventHash != previous.EventHash {
			t.Fatalf("precision or hash link differs at sequence %d", current.Sequence)
		}
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close PostgreSQL connection pool: %v", err)
	}
	reopened := openPostgresTestDB(t, dsn)
	repo = NewSQLStore(reopened)
	persisted, err := repo.ListAuditEvents(ctx)
	if err != nil || !reflect.DeepEqual(persisted, beforeReopen) {
		t.Fatalf("audit rows differ after reopen: %v", err)
	}
	integrity, err := repo.VerifyAuditChain(ctx)
	if err != nil || !integrity.Valid || integrity.EventCount != 3 ||
		integrity.LastEventHash != persisted[2].EventHash {
		t.Fatalf("verify reopened audit chain: %#v, %v", integrity, err)
	}

	result, err := reopened.ExecContext(ctx, `
        UPDATE audit_events SET created_at = created_at + INTERVAL '1 microsecond' WHERE id = $1`,
		persisted[2].ID)
	if err != nil {
		t.Fatalf("alter synthetic fixture timestamp: %v", err)
	}
	if affected, err := result.RowsAffected(); err != nil || affected != 1 {
		t.Fatalf("timestamp tamper changed %d rows: %v", affected, err)
	}
	integrity, err = repo.VerifyAuditChain(ctx)
	if err != nil || integrity.Valid || integrity.FailureReason != "event_hash_mismatch" {
		t.Fatalf("verify altered audit chain: %#v, %v", integrity, err)
	}
	next := testAuditEvent("rejected", "system", "api_key.created", "api_key", "rejected", prior.Add(3*time.Second))
	if err := repo.CreateAuditEvent(ctx, next); !errors.Is(err, domain.ErrAuditIntegrity) {
		t.Fatalf("append against altered chain returned %v, want audit integrity error", err)
	}
	afterTamper, err := repo.ListAuditEvents(ctx)
	if err != nil || len(afterTamper) != len(persisted) || afterTamper[2].EventHash != persisted[2].EventHash {
		t.Fatalf("append changed the altered chain: %d events, %v", len(afterTamper), err)
	}
}

func TestAuditTimestampPrecisionMismatchModel(t *testing.T) {
	// Model a PostgreSQL timestamp round trip without starting a database.
	// Fractional nanoseconds are deliberately less than half a microsecond,
	// so truncating and rounding produce the same persisted value.
	stamp := time.Date(2026, 12, 12, 0, 23, 48, 123456123, time.UTC)
	input := domain.AuditEvent{
		ID: "fixture-event", Actor: "system", Action: "api_key.created",
		ResourceType: "api_key", ResourceID: "fixture-key", MetadataJSON: "{}",
		CreatedAt: stamp,
	}
	signed, err := withAuditEventHash(1, "", input)
	if err != nil {
		t.Fatal(err)
	}
	if result := verifyAuditEvents([]domain.AuditEvent{signed}, domain.AuditChainCheckpoint{}); !result.Valid {
		t.Fatalf("unpersisted event did not verify: %#v", result)
	}
	signed.CreatedAt = stamp.Truncate(time.Microsecond)
	if result := verifyAuditEvents([]domain.AuditEvent{signed}, domain.AuditChainCheckpoint{}); result.Valid || result.FailureReason != "event_hash_mismatch" {
		t.Fatalf("read-back event did not detect precision loss: %#v", result)
	}
}
