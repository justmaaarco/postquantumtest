package scanner

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseCIDRTarget(t *testing.T) {
	t.Run("valid CIDRs", func(t *testing.T) {
		cases := []struct {
			raw        string
			wantPrefix string
			wantPort   string
		}{
			{"192.0.2.0/30", "192.0.2.0/30", ""},
			{"192.0.2.5/30", "192.0.2.5/30", ""},
			{"192.0.2.0/24:8443", "192.0.2.0/24", "8443"},
			{"192.0.2.1/32:443", "192.0.2.1/32", "443"},
			{"2001:db8::/126", "2001:db8::/126", ""},
			{"[2001:db8::/126]:8443", "2001:db8::/126", "8443"},
			{"[2001:db8::/126]", "2001:db8::/126", ""},
		}
		for _, tc := range cases {
			p, port, isCIDR, err := ParseCIDRTarget(tc.raw)
			if err != nil {
				t.Errorf("ParseCIDRTarget(%q) unexpected error: %v", tc.raw, err)
				continue
			}
			if !isCIDR {
				t.Errorf("ParseCIDRTarget(%q) isCIDR=false, want true", tc.raw)
				continue
			}
			if p.String() != tc.wantPrefix || port != tc.wantPort {
				t.Errorf("ParseCIDRTarget(%q) = (%q, %q), want (%q, %q)", tc.raw, p.String(), port, tc.wantPrefix, tc.wantPort)
			}
		}
	})

	t.Run("non-CIDRs", func(t *testing.T) {
		cases := []string{
			"",
			"example.com",
			"example.com:8443",
			"example.com/path",
			"example.com/24",
			"https://example.com/v1/health",
			"https://192.0.2.1/24",
			"192.0.2.1",
			"192.0.2.1:443",
			"192.0.2.1/health",
			"[2001:db8::1]:443",
		}
		for _, raw := range cases {
			_, _, isCIDR, err := ParseCIDRTarget(raw)
			if err != nil || isCIDR {
				t.Errorf("ParseCIDRTarget(%q) = (isCIDR=%v, err=%v), want (false, nil)", raw, isCIDR, err)
			}
		}
	})

	t.Run("malformed CIDRs", func(t *testing.T) {
		cases := []string{
			"192.0.2.0/33",
			"2001:db8::/129",
			"192.0.2.0/24:0",
			"192.0.2.0/24:70000",
			"192.0.2.0/24:abc",
			"192.0.2.0/24:",
			"[2001:db8::/126]:",
			"[2001:db8::/126]:99999",
			"2001:db8::/126:8443",
		}
		for _, raw := range cases {
			_, _, isCIDR, err := ParseCIDRTarget(raw)
			if !isCIDR || err == nil {
				t.Errorf("ParseCIDRTarget(%q) = (isCIDR=%v, err=%v), want (true, non-nil error)", raw, isCIDR, err)
			}
		}
	})
}

func TestCIDRHostCount(t *testing.T) {
	cases := []struct {
		cidr string
		want string
	}{
		{"192.0.2.0/30", "2"},
		{"192.0.2.0/24", "254"},
		{"192.0.2.0/31", "2"},
		{"192.0.2.1/32", "1"},
		{"10.0.0.0/8", "16777214"},
		{"2001:db8::/126", "4"},
		{"2001:db8::1/128", "1"},
		{"2001:db8::/64", "18446744073709551616"},
	}
	for _, tc := range cases {
		p := netip.MustParsePrefix(tc.cidr)
		if got := CIDRHostCount(p).String(); got != tc.want {
			t.Errorf("CIDRHostCount(%q) = %s, want %s", tc.cidr, got, tc.want)
		}
	}
}

func TestExpandCIDRTarget(t *testing.T) {
	t.Run("IPv4 /30 excludes network and broadcast", func(t *testing.T) {
		got, isCIDR, err := ExpandCIDRTarget("192.0.2.0/30", DefaultMaxCIDRHosts)
		if err != nil || !isCIDR {
			t.Fatalf("ExpandCIDRTarget unexpected: isCIDR=%v err=%v", isCIDR, err)
		}
		want := []string{"192.0.2.1", "192.0.2.2"}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("unmasked IPv4 /30 canonicalizes", func(t *testing.T) {
		got, isCIDR, err := ExpandCIDRTarget("192.0.2.5/30", DefaultMaxCIDRHosts)
		if err != nil || !isCIDR {
			t.Fatalf("ExpandCIDRTarget unexpected: isCIDR=%v err=%v", isCIDR, err)
		}
		want := []string{"192.0.2.5", "192.0.2.6"}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("IPv4 /31 keeps both addresses", func(t *testing.T) {
		got, _, err := ExpandCIDRTarget("192.0.2.0/31", DefaultMaxCIDRHosts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"192.0.2.0", "192.0.2.1"}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("IPv4 /32 keeps single address", func(t *testing.T) {
		got, _, err := ExpandCIDRTarget("192.0.2.9/32", DefaultMaxCIDRHosts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"192.0.2.9"}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("IPv4 /24 with port applies port to every usable host", func(t *testing.T) {
		got, _, err := ExpandCIDRTarget("192.0.2.0/24:8443", DefaultMaxCIDRHosts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 254 {
			t.Fatalf("len = %d, want 254", len(got))
		}
		if got[0] != "192.0.2.1:8443" || got[len(got)-1] != "192.0.2.254:8443" {
			t.Errorf("first=%q last=%q, want 192.0.2.1:8443 .. 192.0.2.254:8443", got[0], got[len(got)-1])
		}
	})

	t.Run("IPv6 /126 keeps all addresses with optional port", func(t *testing.T) {
		got, _, err := ExpandCIDRTarget("[2001:db8::/126]:8443", DefaultMaxCIDRHosts)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"[2001:db8::]:8443",
			"[2001:db8::1]:8443",
			"[2001:db8::2]:8443",
			"[2001:db8::3]:8443",
		}
		if !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})

	t.Run("oversized prefixes rejected with count and limit", func(t *testing.T) {
		for _, tc := range []struct {
			raw       string
			wantCount string
		}{
			{"10.0.0.0/8", "16777214"},
			{"2001:db8::/64", "18446744073709551616"},
		} {
			_, isCIDR, err := ExpandCIDRTarget(tc.raw, DefaultMaxCIDRHosts)
			if !isCIDR || err == nil {
				t.Fatalf("ExpandCIDRTarget(%q) expected error, got isCIDR=%v err=%v", tc.raw, isCIDR, err)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.wantCount) || !strings.Contains(msg, "--max-cidr-hosts") {
				t.Errorf("error %q should include host count %q and --max-cidr-hosts", msg, tc.wantCount)
			}
		}
	})
}

func TestNormalizeTarget_RejectsUnexpandedCIDR(t *testing.T) {
	cases := []string{
		"192.0.2.0/24",
		"192.0.2.0/24:8443",
		"2001:db8::/126",
		"[2001:db8::/126]:8443",
		"192.0.2.0/33",
	}
	for _, raw := range cases {
		h, p, a, err := NormalizeTarget(raw, "443")
		if err == nil {
			t.Errorf("NormalizeTarget(%q) succeeded with (%q,%q,%q), want CIDR error", raw, h, p, a)
			continue
		}
		if !strings.Contains(strings.ToLower(err.Error()), "cidr") {
			t.Errorf("NormalizeTarget(%q) error = %q, want message mentioning CIDR", raw, err.Error())
		}
	}
}
