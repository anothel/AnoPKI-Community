// SPDX-License-Identifier: MPL-2.0
package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestACMEFixedDefaultsLimitProtocolOrders(t *testing.T) {
	api := newTestAPI(t)
	identity := api.createIdentity(t)
	issuer := api.createIssuer(t)
	createProfile := func(name string, fields map[string]any) apiCertificateProfile {
		body := map[string]any{"name": name, "issuer_id": issuer.ID, "validity_period_seconds": 86400}
		for key, value := range fields {
			body[key] = value
		}
		var profile apiCertificateProfile
		assertStatus(t, api.doJSON(t, http.MethodPost, "/certificate-profiles", "admin", body, &profile), http.StatusCreated)
		return profile
	}
	limited := createProfile("limited", map[string]any{"allowed_dns_patterns": []string{"*.example.test"}})
	excluding := createProfile("excluding", map[string]any{"allowed_dns_patterns": []string{"*.other.test"}})
	open := createProfile("open", nil)

	order := func(cfg ACMEConfig, extra map[string]any) int {
		server := httptest.NewServer(NewWithAuthAndACME(api.service, AuthConfig{Mode: AuthModeDev}, cfg))
		defer server.Close()
		api.client, api.url = server.Client(), server.URL
		_, _, nonce := api.doACMENonce(t)
		var account apiACMEProtocolAccount
		response := api.doACMEJWSWithResponse(t, "/acme/new-account", nonce, "", api.acmeSigner, map[string]any{
			"contact": []string{"mailto:ops@example.test"}, "termsOfServiceAgreed": true,
		}, &account)
		if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
			t.Fatalf("new-account status = %d", response.StatusCode)
		}
		name := "edge-01.example.test"
		if extra["name"] != nil {
			name = extra["name"].(string)
			extra = nil
		}
		body := map[string]any{"identifiers": []map[string]any{{"type": "dns", "value": name}}}
		for key, value := range extra {
			body[key] = value
		}
		_, _, nonce = api.doACMENonce(t)
		var got map[string]any
		return api.doACMEJWSWithResponse(t, "/acme/new-order", nonce, account.Location, api.acmeSigner, body, &got).StatusCode
	}
	config := func(profileID string) ACMEConfig {
		return ACMEConfig{DefaultIdentityID: identity.ID, DefaultIssuerID: issuer.ID, DefaultCertificateProfileID: profileID, DefaultValidityPeriod: 12 * time.Hour, FixedDefaults: true}
	}

	for _, tt := range []struct {
		name  string
		cfg   ACMEConfig
		extra map[string]any
		ok    bool
	}{
		{name: "standard client", cfg: config(limited.ID), ok: true},
		{name: "same profile named", cfg: config(limited.ID), extra: map[string]any{"profile_id": limited.ID}, ok: true},
		{name: "client picks identity", cfg: config(limited.ID), extra: map[string]any{"identity_id": "other"}},
		{name: "client picks issuer", cfg: config(limited.ID), extra: map[string]any{"issuer_id": "other"}},
		{name: "client picks profile", cfg: config(limited.ID), extra: map[string]any{"profile_id": open.ID}},
		// HTTP-01 proves control of one host, never of every name in a zone.
		{name: "wildcard", cfg: config(limited.ID), extra: map[string]any{"name": "*.example.test"}},
		{name: "name with user info", cfg: config(limited.ID), extra: map[string]any{"name": "user@edge-01.example.test"}},
		{name: "name with path", cfg: config(limited.ID), extra: map[string]any{"name": "other.test/x.example.test"}},
		{name: "empty label", cfg: config(limited.ID), extra: map[string]any{"name": "a..example.test"}},
		{name: "name outside profile", cfg: config(excluding.ID)},
		{name: "profile without DNS limits", cfg: config(open.ID)},
		{name: "not configured", cfg: ACMEConfig{FixedDefaults: true}, extra: map[string]any{"identity_id": identity.ID, "issuer_id": issuer.ID, "profile_id": limited.ID}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status := order(tt.cfg, tt.extra)
			if (status == http.StatusCreated) != tt.ok || status >= 500 {
				t.Fatalf("new-order status = %d, want created %t", status, tt.ok)
			}
		})
	}
}
