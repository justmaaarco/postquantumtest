package main

import "testing"

func TestResolveVersion(t *testing.T) {
	for _, tc := range []struct{ name, linked, module, want string }{
		{"release binary", "0.3.0", "(devel)", "0.3.0"},
		{"release binary keeps the linked version", "0.3.0", "v0.4.0", "0.3.0"},
		{"go install at a tag", devVersion, "v0.3.0", "0.3.0"},
		{"go install at a commit", devVersion, "v0.3.1-0.20261214000000-abcdefabcdef", "0.3.1-0.20261214000000-abcdefabcdef"},
		{"local build", devVersion, "(devel)", devVersion},
		{"no module version", devVersion, "", devVersion},
	} {
		if got := resolveVersion(tc.linked, tc.module); got != tc.want {
			t.Errorf("%s: resolveVersion(%q, %q) = %q, want %q", tc.name, tc.linked, tc.module, got, tc.want)
		}
	}
}
