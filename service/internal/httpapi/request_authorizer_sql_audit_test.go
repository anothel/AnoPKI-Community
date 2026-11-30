// SPDX-License-Identifier: MPL-2.0
package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/lifecycle"
	"github.com/anothel/anopki/service/internal/observability"
	"github.com/anothel/anopki/service/internal/store"
)

const (
	sqlAuditTestTimeout = 5 * time.Second
	sqlAuditActor       = "sqlite-audit-writer"
	sqlAuditKeyID       = "sqlite-audit-write-key"
	sqlAuditToken       = "fixture-bearer-value"
	sqlAuditCookie      = "fixture-cookie-value"
	sqlAuditQuery       = "fixture-query-value"
	sqlAuditIdentity    = "fixture-body-value"
	sqlAuditPolicy      = "fixture-policy-v1"
	sqlAuditDatabase    = "request-audit.db"
	sqlAuditMetric      = "authorization:audit_persistence_failure"
)

type sqlAuditRequestCase struct {
	name        string
	decision    AuthorizationOutcome
	childErr    error
	parentErr   error
	status      int
	outcome     string
	evaluator   string
	metricDelta int64
}

func TestRequestAuthorizerSQLAudit(t *testing.T) {
	// Run the cases sequentially because the event counter is process-wide.
	controls := []sqlAuditRequestCase{
		{name: "healthy_allow", decision: AuthorizationOutcomeAllow, status: http.StatusCreated, outcome: "allow", evaluator: "ok"},
		{name: "healthy_deny", decision: AuthorizationOutcomeDeny, status: http.StatusForbidden, outcome: "deny", evaluator: "ok"},
	}
	controlsPassed := true
	for _, tc := range controls {
		if !t.Run(tc.name, func(t *testing.T) { testSQLAuditRequest(t, tc) }) {
			controlsPassed = false
		}
	}
	if !controlsPassed {
		t.Fatal("healthy SQL controls failed; cancellation cases were not run")
	}

	cancellations := []sqlAuditRequestCase{
		{
			name: "evaluator_deadline_live_parent", decision: AuthorizationOutcomeAllow,
			childErr: context.DeadlineExceeded, status: http.StatusForbidden, outcome: "error", evaluator: "timeout",
		},
		{
			name: "parent_canceled_during_evaluation", decision: AuthorizationOutcomeAllow,
			childErr: context.Canceled, parentErr: context.Canceled, status: http.StatusForbidden, metricDelta: 1,
		},
	}
	for _, tc := range cancellations {
		t.Run(tc.name, func(t *testing.T) { testSQLAuditRequest(t, tc) })
	}
	t.Run("canceled_before_failure_audit_transaction", func(t *testing.T) {
		db, repo, svc, signer := newSQLAuditFixture(t)
		before := readSQLAuditEvents(t, repo)
		ctx, cancel := context.WithTimeout(t.Context(), sqlAuditTestTimeout)
		defer cancel()
		ctx = lifecycle.WithAuditRequestMetadata(ctx, lifecycle.AuditRequestMetadata{RequestID: "sqlite-audit-transaction-control"})
		cancel()

		metricBefore := observability.EventMetricValue(sqlAuditMetric)
		err := svc.RecordAPIFailure(ctx, sqlAuditActor, lifecycle.APIFailureAuditRequest{
			Method: http.MethodPost, Path: "/identities", StatusCode: http.StatusForbidden, Err: domain.ErrForbidden,
		})
		assertSQLAuditMetricDelta(t, metricBefore, 0)
		if ctx.Err() != context.Canceled || !errors.Is(err, context.Canceled) {
			t.Errorf("transaction control context = %v, RecordAPIFailure = %v, want context.Canceled for both", ctx.Err(), err)
		}
		assertSQLAuditDelta(t, repo, before, 0)
		assertSQLAuditDomainState(t, db, signer, 0)
		t.Log("direct failure-audit control used a pre-canceled context; expected zero new audit rows")
	})
	t.Run("unrelated_authentication_rejection", func(t *testing.T) {
		db, repo, svc, signer := newSQLAuditFixture(t)
		before := readSQLAuditEvents(t, repo)
		ctx, cancel := context.WithCancel(t.Context())
		// Missing credentials reject before authorization. The canceled context also prevents audit persistence.
		cancel()
		server := NewWithAuthorizer(svc, AuthConfig{Mode: AuthModeAPIKey}, ACMEConfig{}, nil)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/identities", nil)
		res := httptest.NewRecorder()

		metricBefore := observability.EventMetricValue(sqlAuditMetric)
		server.ServeHTTP(res, req)
		assertSQLAuditMetricDelta(t, metricBefore, 0)
		if res.Code != http.StatusUnauthorized {
			t.Errorf("recorder status = %d, want %d", res.Code, http.StatusUnauthorized)
		}
		assertSQLAuditDelta(t, repo, before, 0)
		assertSQLAuditDomainState(t, db, signer, 0)
	})
}

func assertSQLAuditMetricDelta(t *testing.T, before, want int64) {
	t.Helper()
	got := observability.EventMetricValue(sqlAuditMetric) - before
	if got != want {
		t.Errorf("%s delta = %d, want %d", sqlAuditMetric, got, want)
	}
	t.Logf("%s delta = %d", sqlAuditMetric, got)
}

func testSQLAuditRequest(t *testing.T, tc sqlAuditRequestCase) {
	t.Helper()
	db, repo, svc, signer := newSQLAuditFixture(t)
	before := readSQLAuditEvents(t, repo)
	parent, cancel := context.WithTimeout(t.Context(), sqlAuditTestTimeout)
	defer cancel()

	requestID := "sqlite-audit-" + tc.name
	decisionID := "decision-" + tc.name
	var calls int
	childTimeout := defaultAuthorizationTimeout
	if tc.childErr == context.DeadlineExceeded {
		childTimeout = 100 * time.Millisecond
	}
	authorizer := requestAuthorizerFunc(func(child context.Context, input AuthorizationInput) (AuthorizationResult, error) {
		calls++
		if input.RequestID != requestID || input.ActorID != sqlAuditActor ||
			input.RequiredScope != string(requiredScopeWrite) || input.AuthenticationMethod != string(AuthModeAPIKey) ||
			input.HTTPMethod != http.MethodPost || input.RoutePattern != "/identities" {
			t.Fatal("evaluator did not receive the expected authenticated write request")
		}
		if parent.Err() != nil || child.Err() != nil {
			t.Fatalf("contexts at evaluator entry: parent = %v, child = %v, want both live", parent.Err(), child.Err())
		}
		if tc.parentErr == context.Canceled {
			// Cancel inside the synchronous evaluator, after authentication and before returning allow.
			cancel()
		}
		if tc.childErr != nil {
			select {
			case <-child.Done():
			case <-time.After(sqlAuditTestTimeout):
				t.Fatal("evaluator context did not finish within the test bound")
			}
		}
		if child.Err() != tc.childErr || parent.Err() != tc.parentErr {
			t.Fatalf("contexts at evaluator return: parent = %v, child = %v, want %v and %v",
				parent.Err(), child.Err(), tc.parentErr, tc.childErr)
		}
		t.Logf("evaluator entered with live contexts and returned %s with child=%v parent=%v", tc.decision, child.Err(), parent.Err())
		return AuthorizationResult{
			Outcome: tc.decision, DecisionID: decisionID, PolicyRevision: sqlAuditPolicy, ReasonCode: "fixture.identity.create",
		}, nil
	})
	server := NewWithAuthorizer(svc, AuthConfig{Mode: AuthModeAPIKey, AuthorizationTimeout: childTimeout}, ACMEConfig{}, authorizer)
	req := httptest.NewRequestWithContext(parent, http.MethodPost, "/identities?probe="+sqlAuditQuery,
		strings.NewReader(`{"type":"machine","name":"`+sqlAuditIdentity+`"}`))
	req.Header.Set("Authorization", "Bearer "+sqlAuditToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "session="+sqlAuditCookie)
	req.Header.Set("X-Request-ID", requestID)
	res := httptest.NewRecorder()
	metricBefore := observability.EventMetricValue(sqlAuditMetric)
	server.ServeHTTP(res, req)
	assertSQLAuditMetricDelta(t, metricBefore, tc.metricDelta)

	if calls != 1 || res.Code != tc.status || res.Header().Get("X-Request-ID") != requestID || parent.Err() != tc.parentErr {
		t.Errorf("evaluator calls = %d, recorder status = %d, request ID matched = %t, parent = %v; want 1, %d, true, %v",
			calls, res.Code, res.Header().Get("X-Request-ID") == requestID, parent.Err(), tc.status, tc.parentErr)
	}
	wantIdentities := 0
	if tc.status == http.StatusCreated {
		wantIdentities = 1
	} else {
		var body errorResponse
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || body.Error != domain.ErrForbidden.Error() {
			t.Error("recorder did not return the public forbidden response")
		}
	}
	assertSQLAuditDomainState(t, db, signer, wantIdentities)
	readCtx, stop := context.WithTimeout(t.Context(), sqlAuditTestTimeout)
	defer stop()
	key, err := repo.GetAPIKey(readCtx, sqlAuditKeyID)
	if err != nil {
		t.Fatalf("read back authenticated API key: %v", err)
	}
	if !key.LastUsedAt.Equal(testNow) || !key.UpdatedAt.Equal(testNow) {
		t.Errorf("stored API key last used at %s and updated at %s, want %s for both", key.LastUsedAt, key.UpdatedAt, testNow)
	}
	if tc.parentErr == context.Canceled {
		// A valid chain with no new rows records the current best-effort audit gap.
		assertSQLAuditDelta(t, repo, before, 0)
		t.Logf("recorder status=%d; parent cancellation: zero new audit rows is a persistence gap", res.Code)
		return
	}

	event := assertSQLAuditDelta(t, repo, before, 1)[0]
	wantMetadata := map[string]any{
		"request_id":                     requestID,
		"auth_method":                    string(AuthModeAPIKey),
		"api_key_id":                     sqlAuditKeyID,
		"authorization_decision_id":      decisionID,
		"authorization_outcome":          tc.outcome,
		"authorization_evaluator_status": tc.evaluator,
		"authorization_policy_revision":  sqlAuditPolicy,
		"authorization_reason_code":      "fixture.identity.create",
	}
	if tc.status == http.StatusCreated {
		var body apiIdentity
		if err := json.Unmarshal(res.Body.Bytes(), &body); err != nil || body.ID == "" {
			t.Fatal("created response did not contain an identity ID")
		}
		identity, err := repo.GetIdentity(readCtx, body.ID)
		if err != nil || identity.Name != sqlAuditIdentity || identity.Type != domain.IdentityMachine {
			t.Fatalf("read back created machine identity: %v", err)
		}
		if event.Action != "identity.created" || event.ResourceType != "identity" || event.ResourceID != identity.ID {
			t.Error("success audit did not identify the committed identity")
		}
		wantMetadata["result_code"] = "ok"
		wantMetadata["identity_id"] = identity.ID
	} else {
		if event.Action != "api.request_failed" || event.ResourceType != "api" {
			t.Error("denied request did not produce a failed-request audit event")
		}
		wantMetadata["result_code"] = "error"
		wantMetadata["error_code"] = "forbidden"
		wantMetadata["http_method"] = http.MethodPost
		wantMetadata["http_path"] = "/identities"
		wantMetadata["http_status"] = float64(http.StatusForbidden)
	}
	if event.Actor != sqlAuditActor {
		t.Error("audit event actor differs from the authenticated actor")
	}
	for _, marker := range []string{sqlAuditToken, sqlAuditCookie, sqlAuditQuery, sqlAuditIdentity, lifecycle.HashAPIKeyToken(sqlAuditToken), sqlAuditDatabase} {
		if strings.Contains(event.MetadataJSON, marker) {
			t.Fatal("audit metadata included a private fixture value")
		}
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(event.MetadataJSON), &metadata); err != nil {
		t.Fatal("audit metadata was not a JSON object")
	}
	assertAuthorizationAuditMetadata(t, metadata, wantMetadata)
	t.Logf("recorder status=%d; audit action=%s request=%s decision=%s", res.Code, event.Action, requestID, decisionID)
}

func newSQLAuditFixture(t *testing.T) (*sql.DB, *store.SQLStore, *lifecycle.Service, *fakeIssuer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sqlAuditTestTimeout)
	defer cancel()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), sqlAuditDatabase))
	if err != nil {
		t.Fatalf("open disposable SQLite database: %v", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close disposable SQLite database: %v", err)
		}
	})
	if err := store.ApplyInitialMigration(ctx, db, "sqlite"); err != nil {
		t.Fatalf("migrate SQLite fixture: %v", err)
	}
	var version string
	if err := db.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		t.Fatalf("read SQLite version: %v", err)
	}
	t.Logf("migrated SQLite %s file database", version)
	repo := store.NewSQLStore(db)
	if err := repo.CreateAPIKey(ctx, domain.APIKey{
		ID: sqlAuditKeyID, Name: sqlAuditKeyID, Actor: sqlAuditActor,
		TokenHash: lifecycle.HashAPIKeyToken(sqlAuditToken), Status: domain.APIKeyActive,
		Scopes:    []domain.APIKeyScope{domain.APIKeyScopeWrite},
		CreatedAt: testNow.Add(-time.Minute), UpdatedAt: testNow.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("seed synthetic write-scoped API key: %v", err)
	}
	// Seed one known audit row so cancellation also verifies a retained chain head.
	if err := repo.CreateAuditEvent(ctx, testHTTPAuditEvent("fixture-audit-anchor", sqlAuditActor, "fixture.seeded", "fixture", "anchor", testNow)); err != nil {
		t.Fatalf("seed audit chain: %v", err)
	}
	signer := &fakeIssuer{}
	assertSQLAuditDomainState(t, db, signer, 0)
	return db, repo, lifecycle.New(repo, signer, fixedClock{now: testNow}, &fakeIDGenerator{}), signer
}

func readSQLAuditEvents(t *testing.T, repo *store.SQLStore) []domain.AuditEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sqlAuditTestTimeout)
	defer cancel()
	events, err := repo.ListAuditEvents(ctx)
	if err != nil {
		t.Fatalf("read audit rows with independent context: %v", err)
	}
	chain, err := repo.VerifyAuditChain(ctx)
	if err != nil {
		t.Fatalf("verify audit chain: %v", err)
	}
	if len(events) == 0 || !chain.Valid || chain.EventCount != len(events) ||
		chain.FirstSequence != 1 || chain.LastSequence != int64(len(events)) ||
		chain.LastEventHash != events[len(events)-1].EventHash {
		t.Fatalf("unexpected persisted audit chain: %+v (listed rows: %d)", chain, len(events))
	}
	return events
}

func assertSQLAuditDelta(t *testing.T, repo *store.SQLStore, before []domain.AuditEvent, wantNew int) []domain.AuditEvent {
	t.Helper()
	after := readSQLAuditEvents(t, repo)
	if len(after) != len(before)+wantNew {
		t.Fatalf("new audit rows = %d, want %d (before = %d, after = %d)",
			len(after)-len(before), wantNew, len(before), len(after))
	}
	if !slices.Equal(before, after[:len(before)]) {
		t.Fatal("existing audit rows changed across the operation")
	}
	newEvents := after[len(before):]
	for _, event := range newEvents {
		t.Logf("new audit event ID=%s sequence=%d", event.ID, event.Sequence)
	}
	t.Logf("audit row delta=%d; recorded hash chain valid", len(newEvents))
	return newEvents
}

func assertSQLAuditDomainState(t *testing.T, db *sql.DB, signer *fakeIssuer, wantIdentities int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sqlAuditTestTimeout)
	defer cancel()
	var identities, enrollments, certificates, outbox int
	err := db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM identities),
		(SELECT count(*) FROM enrollments),
		(SELECT count(*) FROM certificates),
		(SELECT count(*) FROM outbox_messages)`).Scan(&identities, &enrollments, &certificates, &outbox)
	if err != nil {
		t.Fatalf("read domain counts with independent context: %v", err)
	}
	signing := len(signer.requests) + len(signer.crlRequests) + len(signer.ocspResponses)
	t.Logf("domain counts: identities=%d enrollments=%d certificates=%d outbox=%d signer calls=%d",
		identities, enrollments, certificates, outbox, signing)
	if identities != wantIdentities || enrollments != 0 || certificates != 0 || outbox != 0 || signing != 0 {
		t.Fatalf("unexpected domain state or signing; want %d identities and zero other counts", wantIdentities)
	}
}
