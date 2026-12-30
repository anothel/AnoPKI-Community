// SPDX-License-Identifier: MPL-2.0
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/anothel/anopki/service/internal/keyref"
)

type keyProviderClass string

const keyProviderFile keyProviderClass = keyProviderClass(keyref.ClassFile)

// The core CLI reads the same variable and applies the same rule when it signs.
const allowProductionFileKeysEnv = "ANOPKI_ALLOW_FILE_KEYS_IN_PRODUCTION"

type keyRefReadinessPolicy struct {
	Production            bool
	AllowFileInProduction bool
}

// loadProductionFileKeyOptIn accepts only true or false so that the service and
// the core CLI can never disagree about the setting.
func loadProductionFileKeyOptIn(value, goos string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "false":
		return false, nil
	case "true":
	default:
		return false, fmt.Errorf("%s must be true or false", allowProductionFileKeysEnv)
	}
	if !isProductionEnv(os.Getenv("ANOPKI_ENV")) {
		return false, nil
	}
	if goos == "windows" {
		return false, fmt.Errorf("%s is not supported on Windows", allowProductionFileKeysEnv)
	}
	return true, nil
}

func checkReadableKeyRef(keyRef string, policy keyRefReadinessPolicy) error {
	switch provider := keyRefProvider(keyRef); provider {
	case keyProviderFile:
		if policy.Production && !policy.AllowFileInProduction {
			return fmt.Errorf("file key provider is not allowed in production")
		}
		file, err := os.Open(fileKeyRefPath(keyRef)) // #nosec G304 -- operator-managed key_ref.
		if err != nil {
			return err
		}
		defer file.Close()
		if policy.Production {
			info, err := file.Stat()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
				return fmt.Errorf("production key file must be a regular file accessible only by its owner")
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported key provider %q", provider)
	}
}

func keyRefProvider(keyRef string) keyProviderClass {
	return keyProviderClass(keyref.Class(keyRef))
}

func fileKeyRefPath(keyRef string) string {
	return keyref.FilePath(keyRef)
}

type keyProviderPolicyMetadata struct {
	SupportedClasses              []string `json:"supported_classes"`
	FileProviderExportability     string   `json:"file_provider_exportability"`
	FileProviderAllowedProduction bool     `json:"file_provider_allowed_in_production"`
	CoreSigningEvidenceRequired   bool     `json:"core_signing_evidence_required"`
	AutomaticProviderFallback     bool     `json:"automatic_provider_fallback"`
}

func communityKeyProviderPolicyMetadata(fileAllowedInProduction bool) keyProviderPolicyMetadata {
	return keyProviderPolicyMetadata{
		SupportedClasses:              []string{string(keyProviderFile)},
		FileProviderExportability:     string(keyref.ExportabilityExportable),
		FileProviderAllowedProduction: fileAllowedInProduction,
		CoreSigningEvidenceRequired:   true,
		AutomaticProviderFallback:     false,
	}
}
