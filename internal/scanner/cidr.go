package scanner

import (
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// DefaultMaxCIDRHosts is the default upper bound on total expanded CIDR hosts per scan run.
// It covers one IPv4 /22, so a mistyped prefix cannot start a scan of a large network.
const DefaultMaxCIDRHosts = 1024

// ParseCIDRTarget parses a raw target string to determine whether it specifies
// an IPv4 or IPv6 CIDR prefix with an optional port suffix.
//
// Supported forms:
//   - 192.0.2.0/24
//   - 192.0.2.0/24:8443
//   - 2001:db8::/126
//   - [2001:db8::/126]:8443
//   - [2001:db8::/126]
//
// Non-CIDR inputs (such as URLs with schemes, hostnames, or host/path) return
// isCIDR=false and err=nil. Malformed CIDR inputs (such as invalid prefix
// lengths or invalid ports on a CIDR) return isCIDR=true and a non-nil error.
func ParseCIDRTarget(raw string) (prefix netip.Prefix, port string, isCIDR bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "://") || !strings.Contains(trimmed, "/") {
		return netip.Prefix{}, "", false, nil
	}

	// Bracketed IPv6 CIDR with optional port: [2001:db8::/126]:8443 or [2001:db8::/126]
	if strings.HasPrefix(trimmed, "[") {
		closeIdx := strings.IndexByte(trimmed, ']')
		if closeIdx == -1 {
			return netip.Prefix{}, "", false, nil
		}
		inside := trimmed[1:closeIdx]
		after := trimmed[closeIdx+1:]
		if !strings.Contains(inside, "/") {
			return netip.Prefix{}, "", false, nil
		}

		var parsedPort string
		if after != "" {
			if !strings.HasPrefix(after, ":") {
				return netip.Prefix{}, "", true, fmt.Errorf("invalid CIDR target %q: unexpected suffix %q", raw, after)
			}
			parsedPort = after[1:]
			if err := validatePort(parsedPort); err != nil {
				return netip.Prefix{}, "", true, fmt.Errorf("invalid port in CIDR target %q: %w", raw, err)
			}
		}

		p, parseErr := netip.ParsePrefix(inside)
		if parseErr != nil {
			return netip.Prefix{}, "", true, fmt.Errorf("invalid CIDR prefix %q: %w", raw, parseErr)
		}
		return p, parsedPort, true, nil
	}

	// Fast path: plain IPv4 or IPv6 CIDR without port.
	if p, parseErr := netip.ParsePrefix(trimmed); parseErr == nil {
		return p, "", true, nil
	}

	// Only a single slash is valid for a CIDR target.
	if strings.Count(trimmed, "/") != 1 {
		return netip.Prefix{}, "", false, nil
	}

	left, right, _ := strings.Cut(trimmed, "/")
	addr, addrErr := netip.ParseAddr(left)
	if addrErr != nil {
		// Left side is not an IP address (e.g., "example.com/path").
		return netip.Prefix{}, "", false, nil
	}

	// Check for optional ":port" suffix on the prefix length (e.g., "192.0.2.0/24:8443").
	prefixLenStr, portStr, hasPort := strings.Cut(right, ":")
	if hasPort {
		if addr.Is6() {
			return netip.Prefix{}, "", true, fmt.Errorf("invalid IPv6 CIDR target %q: wrap IPv6 CIDR in brackets when specifying a port (e.g. [%s/%s]:%s)", raw, left, prefixLenStr, portStr)
		}
		if err := validatePort(portStr); err != nil {
			return netip.Prefix{}, "", true, fmt.Errorf("invalid port in CIDR target %q: %w", raw, err)
		}
		p, parseErr := netip.ParsePrefix(left + "/" + prefixLenStr)
		if parseErr != nil {
			return netip.Prefix{}, "", true, fmt.Errorf("invalid CIDR prefix %q: %w", raw, parseErr)
		}
		return p, portStr, true, nil
	}

	// Left side is an IP address and right side has no port.
	// If right side looks numeric (e.g. "192.0.2.0/33" or "2001:db8::/129"), report an invalid CIDR.
	if isAllDigits(right) {
		_, parseErr := netip.ParsePrefix(trimmed)
		return netip.Prefix{}, "", true, fmt.Errorf("invalid CIDR prefix %q: %w", raw, parseErr)
	}

	// Otherwise treat as IP with URL path (e.g. "192.0.2.1/health").
	return netip.Prefix{}, "", false, nil
}

// CIDRHostCount returns the number of scannable host addresses in prefix.
// For IPv4 prefixes /30 and wider, network and broadcast addresses are excluded.
// For IPv4 /31, /32, and all IPv6 prefixes, all addresses in the prefix are included.
func CIDRHostCount(prefix netip.Prefix) *big.Int {
	if !prefix.IsValid() {
		return big.NewInt(0)
	}
	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	total := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
	if prefix.Addr().Is4() && prefix.Bits() <= 30 {
		return total.Sub(total, big.NewInt(2))
	}
	return total
}

// ExpandCIDRPrefix expands a parsed CIDR prefix with an optional port into host
// target strings, rejecting prefixes whose host count exceeds maxHosts.
func ExpandCIDRPrefix(prefix netip.Prefix, port string, maxHosts int) ([]string, error) {
	if maxHosts < 1 {
		return nil, fmt.Errorf("--max-cidr-hosts must be at least 1 (got %d)", maxHosts)
	}
	count := CIDRHostCount(prefix)
	limit := big.NewInt(int64(maxHosts))
	if count.Cmp(limit) > 0 {
		return nil, fmt.Errorf("CIDR prefix %q expands to %s hosts, exceeding --max-cidr-hosts limit (%d)",
			prefix.String(), count.String(), maxHosts)
	}

	n := int(count.Int64())
	masked := prefix.Masked()
	addr := masked.Addr()
	if masked.Addr().Is4() && masked.Bits() <= 30 {
		addr = addr.Next()
	}

	targets := make([]string, 0, n)
	for range n {
		if port != "" {
			targets = append(targets, net.JoinHostPort(addr.String(), port))
		} else {
			targets = append(targets, addr.String())
		}
		addr = addr.Next()
	}
	return targets, nil
}

// ExpandCIDRTarget parses and expands raw if it is a CIDR target, enforcing maxHosts.
// Non-CIDR inputs return (nil, false, nil).
func ExpandCIDRTarget(raw string, maxHosts int) ([]string, bool, error) {
	prefix, port, isCIDR, err := ParseCIDRTarget(raw)
	if err != nil {
		return nil, true, err
	}
	if !isCIDR {
		return nil, false, nil
	}
	hosts, err := ExpandCIDRPrefix(prefix, port, maxHosts)
	if err != nil {
		return nil, true, err
	}
	return hosts, true, nil
}

func validatePort(port string) error {
	if port == "" {
		return fmt.Errorf("empty port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("port %q must be between 1 and 65535", port)
	}
	return nil
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
