package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/justmaaarco/postquantumtest/internal/verify"
)

func TestOfflineVerify(t *testing.T) {
	path := func(s string) string { return filepath.Join("..", "..", "research", "fixtures", s+".json") }
	files := []string{path("baseline"), path("next"), path("day7"), path("day30")}
	var stdout, stderr bytes.Buffer
	args := append([]string{"--records", path("records"), "--format", "json"}, files...)
	if runVerify(args, &stdout, &stderr) != 0 {
		t.Fatal(stderr.String())
	}
	var out verify.Result
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Decisions) != 12 || len(out.RecordsDigest) != 64 || out.Decisions[0].Attribution != "operator" || out.Decisions[5].Attribution != "provider" {
		t.Fatal("missing provenance")
	}
	stdout.Reset()
	if runVerify(files[:2], &stdout, &stderr) != 0 || !strings.Contains(stdout.String(), "pending") {
		t.Fatal(stderr.String())
	}
	invalid := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(invalid, []byte("[] []"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{nil, {"--format", "csv", files[0], files[1]}, {files[0], invalid}, {"--records", invalid, files[0], files[1]}} {
		stdout.Reset()
		if runVerify(bad, &stdout, &stderr) == 0 || stdout.Len() != 0 {
			t.Errorf("invalid input accepted %q", bad)
		}
	}
}
