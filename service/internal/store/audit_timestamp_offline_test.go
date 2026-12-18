// SPDX-License-Identifier: MPL-2.0
package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/anothel/anopki/service/internal/domain"
	"github.com/anothel/anopki/service/internal/httpapi"
	"github.com/anothel/anopki/service/internal/lifecycle"
	"github.com/anothel/anopki/service/internal/store"
)

type auditFixtureClock struct{ at time.Time }

func (c auditFixtureClock) Now() time.Time { return c.at }

func TestAuditTimestampRetainsNanoseconds(t *testing.T) {
	ctx := context.Background()
	stamp := time.Date(2026, time.January, 2, 3, 4, 5, 123456123, time.UTC)
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	if err := store.ApplyInitialMigration(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	for _, backend := range []struct {
		name string
		repo store.Repository
	}{
		{"memory", store.NewMemoryStore()},
		{"sqlite", store.NewSQLStore(db)},
	} {
		t.Run(backend.name, func(t *testing.T) {
			for i, id := range []string{"one", "two"} {
				event := domain.AuditEvent{ID: id, Actor: "system", Action: "api_key.created",
					ResourceType: "api_key", ResourceID: id, MetadataJSON: "{}",
					CreatedAt: stamp.Add(time.Duration(i) * time.Second)}
				if err := backend.repo.CreateAuditEvent(ctx, event); err != nil {
					t.Fatal(err)
				}
			}
			events, err := backend.repo.ListAuditEvents(ctx)
			if err != nil || len(events) != 2 || !events[0].CreatedAt.Equal(stamp) ||
				!events[1].CreatedAt.Equal(stamp.Add(time.Second)) {
				t.Fatalf("nanosecond round trip failed: %d events, %v", len(events), err)
			}
			integrity, err := backend.repo.VerifyAuditChain(ctx)
			if err != nil || !integrity.Valid || integrity.EventCount != 2 {
				t.Fatalf("verify audit chain: %#v, %v", integrity, err)
			}
		})
	}
}

func TestPostgresAuditTimestampAPIKeyCreation(t *testing.T) {
	ctx := context.Background()
	db, _ := store.NewPostgresTestDatabase(t)
	repo := store.NewSQLStore(db)
	clock := auditFixtureClock{at: time.Date(2026, time.January, 2, 3, 4, 5, 123456123, time.UTC)}
	svc := lifecycle.NewWithAPIKeyPepper(repo, nil, clock, lifecycle.UUIDGenerator{}, "test-fixture-pepper")
	const bootstrapToken = "test-only-bootstrap-for-audit-timestamp"
	bootstrap, err := svc.EnsureAPIKey(ctx, "system", lifecycle.EnsureAPIKeyRequest{
		Name: "bootstrap", Actor: "bootstrap", Token: bootstrapToken,
	})
	if err != nil {
		t.Fatalf("bootstrap API key: %v", err)
	}

	handler := httpapi.NewWithAuth(svc, httpapi.AuthConfig{Mode: httpapi.AuthModeAPIKey})
	req := httptest.NewRequest(http.MethodPost, "/api-keys",
		strings.NewReader(`{"name":"pki18-operator","actor":"pki18-operator","scopes":["operator"]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+bootstrapToken)
	const requestID = "pki18-postgres-audit-timestamp"
	req.Header.Set("X-Request-ID", requestID)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusCreated || response.Header().Get("X-Request-ID") != requestID {
		t.Fatalf("POST /api-keys status = %d, want 201 and matching request ID", response.Code)
	}
	var created struct {
		ID        string `json:"id"`
		Token     string `json:"token"`
		TokenHash string `json:"token_hash"`
	}
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil ||
		created.ID == "" || created.Token == "" || created.TokenHash != "" {
		t.Fatal("created key response lacks the ID or token, or exposes a token hash")
	}

	key, err := repo.GetAPIKey(ctx, created.ID)
	if err != nil || key.Name != "pki18-operator" || key.Actor != "pki18-operator" || key.Status != domain.APIKeyActive {
		t.Fatalf("created API key was not committed as expected: %v", err)
	}
	keys, err := repo.ListAPIKeys(ctx)
	if err != nil || len(keys) != 2 {
		t.Fatalf("expected exactly two committed API keys, got %d: %v", len(keys), err)
	}
	events, err := repo.ListAuditEvents(ctx)
	if err != nil || len(events) != 2 || events[0].ResourceID != bootstrap.ID ||
		events[1].Action != "api_key.created" || events[1].ResourceID != created.ID {
		t.Fatalf("expected exactly the bootstrap and correlated API key audit events: %v", err)
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(events[1].MetadataJSON), &metadata); err != nil || metadata["request_id"] != requestID {
		t.Fatal("persisted creation audit event lacks its request ID")
	}
	integrity, err := repo.VerifyAuditChain(ctx)
	if err != nil || !integrity.Valid || integrity.EventCount != 2 || integrity.LastEventHash != events[1].EventHash {
		t.Fatalf("verify committed key audit chain: %#v, %v", integrity, err)
	}
}
