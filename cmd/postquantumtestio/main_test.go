package main

import (
	"flag"
	"io"
	"slices"
	"testing"
)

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

func TestParseArgs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		args  []string
		rest  []string
		quiet bool
		port  string
	}{
		{"flags first", []string{"--quiet", "-p", "8443", "a.test", "b.test"}, []string{"a.test", "b.test"}, true, "8443"},
		{"flags last", []string{"a.test", "b.test", "-p", "8443", "--quiet"}, []string{"a.test", "b.test"}, true, "8443"},
		{"flags between", []string{"a.test", "--quiet", "b.test"}, []string{"a.test", "b.test"}, true, "443"},
		{"after a terminator", []string{"a.test", "--", "--quiet"}, []string{"a.test", "--quiet"}, false, "443"},
		{"nothing", nil, nil, false, "443"},
	} {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		quiet := fs.Bool("quiet", false, "")
		port := fs.String("p", "443", "")
		rest, err := parseArgs(fs, tc.args)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !slices.Equal(rest, tc.rest) || *quiet != tc.quiet || *port != tc.port {
			t.Errorf("%s: got %q quiet=%t port=%s, want %q quiet=%t port=%s", tc.name, rest, *quiet, *port, tc.rest, tc.quiet, tc.port)
		}
	}

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if _, err := parseArgs(fs, []string{"a.test", "--unknown"}); err == nil {
		t.Error("an unknown flag after a target should be an error, not a target")
	}
}
