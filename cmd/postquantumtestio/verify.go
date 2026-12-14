package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/justmaaarco/postquantumtest/internal/diff"
	"github.com/justmaaarco/postquantumtest/internal/verify"
)

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text or json")
	recordsFile := fs.String("records", "", "optional JSON array of redacted change records")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: postquantumtestio verify [flags] BASELINE NEXT [FOLLOWUP ...]")
		fmt.Fprintln(stderr, "Offline only. Supply chronological reports, including day 7-10 and day 30-35 after NEXT. See research/README.md.")
		fs.PrintDefaults()
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if len(rest) < 2 || (*format != "text" && *format != "json") {
		fs.Usage()
		return 2
	}
	inputs := make([]verify.Snapshot, 0, len(rest))
	for _, path := range rest {
		r, digest, err := diff.LoadReport(path)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		inputs = append(inputs, verify.Snapshot{Report: r, SHA256: digest})
	}
	var records []verify.Record
	var digest string
	if *recordsFile != "" {
		raw, err := os.ReadFile(*recordsFile)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&records); err != nil || records == nil || dec.Decode(new(any)) != io.EOF {
			fmt.Fprintln(stderr, "invalid change records, expected one JSON array with the documented fields")
			return 1
		}
		digest = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	result, err := verify.Compare(inputs, records)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	result.RecordsDigest = digest
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(result)
	} else {
		var buf bytes.Buffer
		fmt.Fprintln(&buf, result.Scope)
		for _, d := range result.Decisions {
			fmt.Fprintf(&buf, "%q  %s  %s  actor=%s  %s\n", d.Address, d.Change, d.Persistence, d.Attribution, d.Review)
			for i, o := range d.Observations {
				if o.Reason != "" {
					fmt.Fprintf(&buf, "  report %d: %s\n", i+1, o.Reason)
				}
			}
		}
		_, err = buf.WriteTo(stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
