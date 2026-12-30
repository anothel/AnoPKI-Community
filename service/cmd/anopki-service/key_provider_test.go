// SPDX-License-Identifier: MPL-2.0
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestKeyRefReadinessRejectsLocalFileInProduction(t *testing.T) {
	keyRef := writeReadableKeyRef(t, "issuer.key")

	err := checkReadableKeyRef(keyRef, keyRefReadinessPolicy{Production: true})

	if err == nil || !strings.Contains(err.Error(), "file key provider") {
		t.Fatalf("checkReadableKeyRef error = %v, want file provider production error", err)
	}
}

func TestKeyRefReadinessProductionOptInRequiresOwnerOnlyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("production file keys are not supported on Windows")
	}
	keyRef := writeReadableKeyRef(t, "issuer.key")
	policy := keyRefReadinessPolicy{Production: true, AllowFileInProduction: true}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620} {
		if err := os.Chmod(keyRef, mode); err != nil {
			t.Fatal(err)
		}
		if err := checkReadableKeyRef(keyRef, policy); err == nil || !strings.Contains(err.Error(), "owner") {
			t.Fatalf("mode %o error = %v, want owner-only error", mode, err)
		}
	}
	for _, mode := range []os.FileMode{0o600, 0o400} {
		if err := os.Chmod(keyRef, mode); err != nil {
			t.Fatal(err)
		}
		if err := checkReadableKeyRef(keyRef, policy); err != nil {
			t.Fatalf("mode %o error = %v", mode, err)
		}
	}
}

func TestLoadProductionFileKeyOptIn(t *testing.T) {
	for _, tt := range []struct {
		env, value    string
		want, wantErr bool
	}{
		{env: "production", value: ""},
		{env: "production", value: "false"},
		{env: "production", value: " True ", want: true},
		{env: "", value: "true"},
		{env: "production", value: "1", wantErr: true},
		{env: "production", value: "yes", wantErr: true},
	} {
		t.Setenv("ANOPKI_ENV", tt.env)
		got, err := loadProductionFileKeyOptIn(tt.value, "linux")
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("env %q value %q = %v, %v", tt.env, tt.value, got, err)
		}
	}
	t.Setenv("ANOPKI_ENV", "production")
	if got, err := loadProductionFileKeyOptIn("true", "windows"); got || err == nil {
		t.Errorf("windows opt-in = %v, %v, want an error", got, err)
	}
}

func TestKeyRefReadinessAcceptsFileSchemeInDevelopment(t *testing.T) {
	keyRef := "file:" + writeReadableKeyRef(t, "issuer.key")

	if err := checkReadableKeyRef(keyRef, keyRefReadinessPolicy{}); err != nil {
		t.Fatalf("checkReadableKeyRef returned error: %v", err)
	}
}

func TestKeyRefReadinessRejectsUnsupportedProvider(t *testing.T) {
	err := checkReadableKeyRef("pkcs11:token=ca;object=issuer-a", keyRefReadinessPolicy{})

	if err == nil || !strings.Contains(err.Error(), "unsupported key provider") {
		t.Fatalf("checkReadableKeyRef error = %v, want unsupported provider", err)
	}
}

func TestKeyRefProviderTreatsWindowsAbsolutePathAsFile(t *testing.T) {
	keyRef := filepath.Join(`C:\keys`, "issuer.key")

	if got := keyRefProvider(keyRef); got != keyProviderFile {
		t.Fatalf("keyRefProvider = %q, want %q", got, keyProviderFile)
	}
}

func TestCommunityKeyProviderPolicyMetadata(t *testing.T) {
	metadata := communityKeyProviderPolicyMetadata(false)
	if len(metadata.SupportedClasses) != 1 || metadata.SupportedClasses[0] != "file" {
		t.Fatalf("SupportedClasses = %#v", metadata.SupportedClasses)
	}
	if metadata.FileProviderExportability != "exportable" || metadata.FileProviderAllowedProduction {
		t.Fatalf("file provider policy = %#v", metadata)
	}
	if !metadata.CoreSigningEvidenceRequired || metadata.AutomaticProviderFallback {
		t.Fatalf("signing/fallback policy = %#v", metadata)
	}
}
