// SPDX-License-Identifier: MPL-2.0
package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestListeningBuildVersion(t *testing.T) {
	for _, tc := range []struct {
		version, number, want string
	}{
		{"1.0.0", "42", "1.0.0.42"},
		{"0.1.0-alpha.1", "27", "0.1.0.27"},
		{"1.2.3", "0", "1.2.3.0"},
		{"dev", "0", ""},
		{"dev", "42", ""},
		{"1.2.3.4", "42", ""},
		{"1.2.3-", "42", ""},
		{"1.2.3", "", ""},
		{"1.2.3", "01", ""},
		{"1.2.3", "-1", ""},
		{"1.2.3", "+1", ""},
		{"1.2.3", "1.2", ""},
		{"1.2.3", "42\n", ""},
		{"1.2.3", "18446744073709551616", ""},
	} {
		t.Run(tc.version+"/"+tc.number, func(t *testing.T) {
			var got map[string]string
			calls := 0
			logServiceListening(func(format string, args ...any) {
				calls++
				if err := json.Unmarshal([]byte(fmt.Sprintf(format, args...)), &got); err != nil {
					t.Fatal(err)
				}
			}, ":8080", tc.version, tc.number)
			if calls != 1 || got["event"] != "service.listening" || got["addr"] != ":8080" {
				t.Fatalf("listening event changed: %d, %v", calls, got)
			}
			value, ok := got["internal_version"]
			if value != tc.want || ok != (tc.want != "") {
				t.Fatalf("internal_version = %q, present = %t, want %q", value, ok, tc.want)
			}
		})
	}
}

func TestBuildNumberStaysOutOfPublicVersion(t *testing.T) {
	for _, version := range []string{"1.0.0", "0.1.0-alpha.1", "dev"} {
		handler := newOperationalHandler(http.NotFoundHandler(), operationalConfig{Version: version})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/version", nil))
		var got map[string]json.RawMessage
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
			t.Fatal("invalid version response")
		}
		if len(got) != 6 || string(got["version"]) != strconv.Quote(version) {
			t.Fatalf("unexpected /version shape or version for %s", version)
		}
		for _, field := range []string{"service", "commit", "build_time", "backend", "key_provider_policy"} {
			if _, ok := got[field]; !ok {
				t.Fatalf("missing field %s", field)
			}
		}
	}
}
