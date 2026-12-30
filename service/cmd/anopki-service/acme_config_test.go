// SPDX-License-Identifier: MPL-2.0
package main

import (
	"strings"
	"testing"
)

func TestLoadACMEOrderDefaultsInProduction(t *testing.T) {
	for _, tt := range []struct {
		name, identity, issuer, profile, bootstrap, wantErr string
	}{
		{name: "unset"},
		{name: "complete", identity: "id-1", issuer: "iss-1", profile: "prof-1"},
		{name: "partial", issuer: "iss-1", wantErr: "must be set together"},
		{name: "no profile", identity: "id-1", issuer: "iss-1", wantErr: "must be set together"},
		{name: "with bootstrap", identity: "id-1", issuer: "iss-1", profile: "prof-1", bootstrap: "true", wantErr: "ANOPKI_ACME_BOOTSTRAP_DEFAULTS"},
	} {
		for _, env := range []string{"production", "development"} {
			t.Run(tt.name+"/"+env, func(t *testing.T) {
				t.Setenv("ANOPKI_ENV", env)
				t.Setenv("ANOPKI_ACME_BOOTSTRAP_DEFAULTS", tt.bootstrap)
				t.Setenv("ANOPKI_ACME_DEFAULT_VALIDITY", "")
				t.Setenv("ANOPKI_ACME_IDENTITY_ID", tt.identity)
				t.Setenv("ANOPKI_ACME_ISSUER_ID", tt.issuer)
				t.Setenv("ANOPKI_ACME_PROFILE_ID", tt.profile)
				cfg, err := loadACMEDefaultsConfig()
				if tt.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
						t.Fatalf("error = %v, want %q", err, tt.wantErr)
					}
					return
				}
				if err != nil || cfg.IdentityID != tt.identity || cfg.IssuerID != tt.issuer || cfg.ProfileID != tt.profile {
					t.Fatalf("config = %#v, %v", cfg, err)
				}
			})
		}
	}
}

func TestLoadACMEHTTP01PrivateRanges(t *testing.T) {
	t.Setenv("ANOPKI_ENV", "production")
	t.Setenv("ANOPKI_ACME_HTTP01_BASE_URL", "")
	t.Setenv("ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES", "10.20.0.0/16")
	cfg, err := loadACMEHTTP01VerifierConfig()
	if err != nil || len(cfg.PrivateRanges) != 1 {
		t.Fatalf("config = %#v, %v", cfg, err)
	}
	t.Setenv("ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES", "0.0.0.0/0")
	if _, err := loadACMEHTTP01VerifierConfig(); err == nil || !strings.Contains(err.Error(), "ANOPKI_ACME_HTTP01_ALLOWED_PRIVATE_RANGES") {
		t.Fatalf("error = %v, want the variable name", err)
	}
}
