//go:build !renewal59

// SPDX-License-Identifier: MPL-2.0
package main

import "testing"

func TestC59DefaultBuild(t *testing.T) {
	if startupVerifier59() != nil {
		t.Fatal("default enabled")
	}
}
