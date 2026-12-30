// SPDX-License-Identifier: MPL-2.0
package lifecycle

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"

	"github.com/anothel/anopki/service/internal/domain"
)

func TestParseACMEHTTP01PrivateRanges(t *testing.T) {
	ranges, err := ParseACMEHTTP01PrivateRanges(" 10.20.0.0/16, 192.168.7.5/32 ,fd12:3456::/32,")
	if err != nil || len(ranges) != 3 {
		t.Fatalf("ranges = %v, %v, want 3 ranges", ranges, err)
	}
	if ranges, err := ParseACMEHTTP01PrivateRanges(""); err != nil || len(ranges) != 0 {
		t.Fatalf("empty ranges = %v, %v", ranges, err)
	}
	for _, value := range []string{
		"0.0.0.0/0", "10.0.0.0/7", "172.16.0.0/11", "::/0", "fc00::/6",
		"127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "8.8.8.0/24", "::1/128", "fe80::/10",
		"::ffff:10.0.0.0/104", "10.0.0.1/8", "10.0.0.1", "intranet", "10.0.0.0/8,0.0.0.0/0",
	} {
		if ranges, err := ParseACMEHTTP01PrivateRanges(value); err == nil {
			t.Errorf("ParseACMEHTTP01PrivateRanges(%q) = %v, want error", value, ranges)
		}
	}
}

func TestACMEHTTP01PrivateRangesOpenOnlyListedAddresses(t *testing.T) {
	allowed, err := ParseACMEHTTP01PrivateRanges("10.20.0.0/16,fc00::/7")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{
		"10.20.3.4": true, "::ffff:10.20.3.4": true, "fd12::1": true, "93.184.216.34": true,
		"10.21.0.1": false, "192.168.0.1": false, "127.0.0.1": false, "169.254.169.254": false,
		"100.100.100.200": false, "fd00:ec2::254": false, "::1": false, "fe80::1": false, "0.0.0.0": false,
		"::ffff:10.21.0.1": false, "::ffff:127.0.0.1": false, "::ffff:169.254.169.254": false,
	} {
		if got := acmeHTTP01SafeIP(netip.MustParseAddr(ip), allowed...); got != want {
			t.Errorf("acmeHTTP01SafeIP(%q) = %t, want %t", ip, got, want)
		}
	}
}

func TestACMEHTTP01DialTargetsLimitPrivateRanges(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	lookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("10.20.0.7")}, {IP: net.ParseIP("10.21.0.7")}, {IP: net.ParseIP("127.0.0.1")}}, nil
	}
	targets, err := acmeHTTP01DialTargets(context.Background(), "web.example.internal", "80", lookup, allowed...)
	if err != nil || !reflect.DeepEqual(targets, []string{"10.20.0.7:80"}) {
		t.Fatalf("targets = %v, %v", targets, err)
	}
	if _, err := acmeHTTP01DialTargets(context.Background(), "web.example.internal", "5432", lookup, allowed...); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("private port 5432 error = %v, want ErrInvalidRequest", err)
	}
	if _, err := acmeHTTP01DialTargets(context.Background(), "web.example.internal", "80", lookup); !errors.Is(err, domain.ErrInvalidRequest) {
		t.Fatalf("default error = %v, want ErrInvalidRequest", err)
	}
}

func TestACMEHTTP01PrivateRangesRefuseCrossHostRedirect(t *testing.T) {
	client := newACMEHTTP01Client(true, netip.MustParsePrefix("10.20.0.0/16"))
	via := []*http.Request{httptest.NewRequest(http.MethodGet, "http://web.example.internal/", nil)}
	for target, allowed := range map[string]bool{
		"https://web.example.internal/": true,
		"http://10.20.0.9/admin":        false,
		"http://db.example.internal/":   false,
		"http://169.254.169.254/":       false,
	} {
		err := client.CheckRedirect(httptest.NewRequest(http.MethodGet, target, nil), via)
		if (err == nil) != allowed {
			t.Errorf("redirect to %s error = %v, want allowed %t", target, err, allowed)
		}
	}
}
