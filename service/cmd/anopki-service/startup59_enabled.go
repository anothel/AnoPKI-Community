//go:build renewal59

// SPDX-License-Identifier: MPL-2.0
package main

import "github.com/anothel/anopki/service/internal/store"

func startupVerifier59() verifyLedger59 { return store.VerifyMigration59 }
