package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/diff"
	"github.com/justmaaarco/postquantumtest/internal/report"
	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

const toolName = "postquantumtestio"

// devVersion marks a build without a release version set by the linker.
const devVersion = "dev"

// toolVersion is set for release binaries via -ldflags "-X main.toolVersion=0.3.0".
var toolVersion = devVersion

func main() {
	if info, ok := debug.ReadBuildInfo(); ok {
		toolVersion = resolveVersion(toolVersion, info.Main.Version)
	}

	if len(os.Args) < 2 {
		printUsage(os.Stderr)
		os.Exit(2)
	}

	switch os.Args[1] {
	case "scan":
		os.Exit(runScan(os.Args[2:]))
	case "verify":
		os.Exit(runVerify(os.Args[2:], os.Stdout, os.Stderr))
	case "diff":
		os.Exit(runDiff(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Printf("%s %s\n", toolName, toolVersion)
	case "help", "--help", "-h":
		printUsage(os.Stdout)
	default:
		// Convenience: if user runs `postquantumtestio example.com`, treat it as `postquantumtestio scan example.com`
		if !strings.HasPrefix(os.Args[1], "-") {
			os.Exit(runScan(os.Args[1:]))
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage(os.Stderr)
		os.Exit(2)
	}
}

// resolveVersion lets "go install ...@v0.3.0" report the same version as the 0.3.0 release binary.
// Reports record it, and diff and verify only compare reports from the same version.
func resolveVersion(linked, module string) string {
	if linked != devVersion || module == "" || module == "(devel)" {
		return linked
	}
	return strings.TrimPrefix(module, "v")
}

// parseArgs parses flags before, between and after the other arguments, and returns those arguments.
// The flag package stops at the first one, so "scan example.com --quiet" would scan a host named "--quiet".
// Everything after "--" is taken as it is.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		if parsed := len(args) - fs.NArg(); parsed > 0 && args[parsed-1] == "--" {
			return append(rest, fs.Args()...), nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `postquantumtestio %s — Post-Quantum Cryptography (PQC) & TLS Readiness Scanner
Website: https://postquantumtest.io

Usage:
  postquantumtestio scan [flags] [target ...]
  postquantumtestio diff [flags] <baseline.json> <current.json>
  postquantumtestio verify [--format text|json] [--records FILE] BASELINE NEXT [FOLLOWUP ...]
  postquantumtestio version

Examples:
  # Review synthetic evidence offline
  postquantumtestio verify research/fixtures/baseline.json research/fixtures/next.json

  # Compare existing files locally
  postquantumtestio diff --format json baseline.json current.json

Only scan infrastructure you own or are authorized in writing to assess.
Redirect discovery makes HTTPS requests and may contact additional hosts.
Run "postquantumtestio verify --help" for the offline verification protocol.

Scan Flags:
  -f, --file <path>         Read targets from file (one per line; use "-" for stdin)
  -c, --concurrency <n>     Concurrent workers (default 20)
  -t, --timeout <duration>  Per-probe TCP/TLS timeout (default 8s)
  --retry <n>               Extra attempts per probe after a timeout, a reset or a failed connection (default 0)
  --retry-delay <duration>  Wait before the first retry; doubles each time (default 250ms)
  --max-cidr-hosts <n>      Most addresses a scan may expand from CIDR ranges (default 1024)
  -p, --port <port>         Default port when omitted (default 443)
  -L, --follow-redirects    Request redirects via HTTP(S). Authorize all destinations first
  --format <fmt>            Primary output: table, json, cbom, markdown, html (default table)
  -o, --output <path>       Write primary output to file instead of stdout
  --json-out <path>         Also write full JSON report to path
  --cbom-out <path>         Also write CycloneDX 1.6 CBOM JSON to path
  --md-out <path>           Also write executive Markdown report to path
  --html-out <path>         Also write print-to-PDF HTML report to path
  --client <name>           Organization name for executive/CBOM reports
  --author <name>           Author or operator name for reports
  --title <text>            Custom report title
  --vantage <label>         Measurement vantage label (e.g. "us-east", "uk-lon")
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs

Diff Flags:
  --format <fmt>            Primary output: table, json, markdown, html (default table)
  -o, --output <path>       Write primary output to file instead of stdout
  --json-out <path>         Also write diff JSON to path
  --md-out <path>           Also write Markdown comparison report to path
  --html-out <path>         Also write print-to-PDF HTML comparison report to path
  --evidence-dir <dir>      Write snapshots, comparisons and SHA256SUMS.txt
  --client <name>           Override organization name
  --author <name>           Override author or operator name
  --title <text>            Custom diff report title
  --no-color                Disable ANSI colors in table output
  --quiet                   Suppress stderr progress logs
`, toolVersion)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		filePath        string
		concurrency     int
		timeout         time.Duration
		retries         int
		retryDelay      time.Duration
		maxCIDRHosts    int
		defaultPort     string
		followRedirects bool
		format          string
		outputPath      string
		jsonOut         string
		cbomOut         string
		mdOut           string
		htmlOut         string
		clientName      string
		authorName      string
		reportTitle     string
		vantage         string
		noColor         bool
		quiet           bool
	)

	fs.StringVar(&filePath, "f", "", "Read targets from file ('-' for stdin)")
	fs.StringVar(&filePath, "file", "", "Read targets from file ('-' for stdin)")
	fs.IntVar(&concurrency, "c", 20, "Concurrent workers")
	fs.IntVar(&concurrency, "concurrency", 20, "Concurrent workers")
	fs.DurationVar(&timeout, "t", 8*time.Second, "Per-probe TCP/TLS timeout")
	fs.DurationVar(&timeout, "timeout", 8*time.Second, "Per-probe TCP/TLS timeout")
	fs.IntVar(&retries, "retry", scanner.DefaultRetries, "Extra attempts per probe after a timeout, a reset or a failed connection")
	fs.DurationVar(&retryDelay, "retry-delay", scanner.DefaultRetryDelay, "Wait before the first retry; doubles each time")
	fs.IntVar(&maxCIDRHosts, "max-cidr-hosts", scanner.DefaultMaxCIDRHosts, "Most addresses a scan may expand from CIDR ranges")
	fs.StringVar(&defaultPort, "p", "443", "Default TLS port")
	fs.StringVar(&defaultPort, "port", "443", "Default TLS port")
	fs.BoolVar(&followRedirects, "L", false, "Request redirects via HTTP(S). Authorize all destinations first")
	fs.BoolVar(&followRedirects, "follow-redirects", false, "Request redirects via HTTP(S). Authorize all destinations first")
	fs.StringVar(&format, "format", "table", "Primary output format: table, json, cbom, markdown, html")
	fs.StringVar(&outputPath, "o", "", "Primary output file path")
	fs.StringVar(&outputPath, "output", "", "Primary output file path")
	fs.StringVar(&jsonOut, "json-out", "", "Also write JSON report to file")
	fs.StringVar(&cbomOut, "cbom-out", "", "Also write CycloneDX 1.6 CBOM to file")
	fs.StringVar(&mdOut, "md-out", "", "Also write Markdown report to file")
	fs.StringVar(&htmlOut, "html-out", "", "Also write print-to-PDF HTML report to file")
	fs.StringVar(&clientName, "client", "", "Organization name for reports")
	fs.StringVar(&authorName, "author", "", "Author or operator name for reports")
	fs.StringVar(&reportTitle, "title", "", "Custom report title")
	fs.StringVar(&vantage, "vantage", "", "Measurement vantage label (e.g. us-east)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")
	fs.BoolVar(&quiet, "quiet", false, "Suppress progress output")

	rest, err := parseArgs(fs, args)
	if err != nil {
		return 2
	}
	if retries < 0 {
		fmt.Fprintf(os.Stderr, "error: --retry must be >= 0 (got %d)\n", retries)
		return 2
	}
	if retryDelay < 0 {
		fmt.Fprintf(os.Stderr, "error: --retry-delay must be >= 0 (got %s)\n", retryDelay)
		return 2
	}
	if maxCIDRHosts < 1 {
		fmt.Fprintf(os.Stderr, "error: --max-cidr-hosts must be >= 1 (got %d)\n", maxCIDRHosts)
		return 2
	}

	targets, err := collectTargets(filePath, rest, maxCIDRHosts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading targets: %v\n", err)
		return 1
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "error: no targets provided (pass hostnames as arguments or use -f <file>)")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sc := scanner.New(scanner.Options{
		Concurrency:     concurrency,
		Timeout:         timeout,
		DefaultPort:     defaultPort,
		FollowRedirects: followRedirects,
		Retries:         retries,
		RetryDelay:      retryDelay,
	})

	started := time.Now().UTC()
	var progressFn func(done, total int, res scanner.EndpointResult)
	if !quiet {
		progressFn = func(done, total int, res scanner.EndpointResult) {
			fmt.Fprintf(os.Stderr, "\rScanning [%d/%d] %s -> %s (%s)          ",
				done, total, res.Address, res.Status, res.Grade)
		}
	}

	results := sc.ScanAll(ctx, targets, progressFn)
	if !quiet {
		fmt.Fprintln(os.Stderr)
	}
	completed := time.Now().UTC()

	rep := &scanner.ScanReport{
		SchemaVersion:      scanner.SchemaVersion,
		MethodologyVersion: scanner.MethodologyVersion,
		ToolName:           toolName,
		ToolVersion:        toolVersion,
		GoVersion:          runtime.Version(),
		Vantage:            vantage,
		OfferedPQCGroups:   scanner.OfferedPQCGroupNames(),
		StartedAt:          started,
		CompletedAt:        completed,
		DurationMS:         completed.Sub(started).Milliseconds(),
		ClientName:         clientName,
		AuthorName:         authorName,
		ReportTitle:        reportTitle,
		Summary:            scanner.ComputeSummary(results),
		Results:            results,
	}

	// Write primary output
	useColor := !noColor && outputPath == "" && isTerminal(os.Stdout)
	if err := writePrimaryOutput(format, outputPath, rep, useColor); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s output: %v\n", format, err)
		return 1
	}

	// Write any additional artifacts requested in the same run
	extras := []struct {
		fmtName string
		path    string
	}{
		{"json", jsonOut},
		{"cbom", cbomOut},
		{"markdown", mdOut},
		{"html", htmlOut},
	}
	for _, ex := range extras {
		if ex.path == "" {
			continue
		}
		if err := writePrimaryOutput(ex.fmtName, ex.path, rep, false); err != nil {
			fmt.Fprintf(os.Stderr, "error writing %s artifact (%s): %v\n", ex.fmtName, ex.path, err)
			return 1
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "Wrote %s report: %s\n", ex.fmtName, ex.path)
		}
	}

	return 0
}

func collectTargets(filePath string, positional []string, maxCIDRHosts int) ([]string, error) {
	return collectTargetsWithStdin(filePath, positional, maxCIDRHosts, os.Stdin)
}

func collectTargetsWithStdin(filePath string, positional []string, maxCIDRHosts int, stdin io.Reader) ([]string, error) {
	if maxCIDRHosts < 1 {
		return nil, fmt.Errorf("--max-cidr-hosts must be at least 1 (got %d)", maxCIDRHosts)
	}
	seen := make(map[string]struct{})
	var targets []string
	expandedCIDRHosts := 0

	addOne := func(t string) {
		if _, exists := seen[t]; exists {
			return
		}
		seen[t] = struct{}{}
		targets = append(targets, t)
	}

	add := func(raw string) error {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			return nil
		}

		prefix, port, isCIDR, err := scanner.ParseCIDRTarget(t)
		if err != nil {
			return err
		}
		if !isCIDR {
			addOne(t)
			return nil
		}

		count := scanner.CIDRHostCount(prefix)
		remaining := maxCIDRHosts - expandedCIDRHosts
		if count.Cmp(big.NewInt(int64(remaining))) > 0 {
			if expandedCIDRHosts == 0 {
				return fmt.Errorf("CIDR prefix %q expands to %s hosts, exceeding --max-cidr-hosts limit (%d)",
					prefix.String(), count.String(), maxCIDRHosts)
			}
			total := new(big.Int).Add(count, big.NewInt(int64(expandedCIDRHosts)))
			return fmt.Errorf("CIDR prefix %q expands to %s hosts (total expanded %s), exceeding --max-cidr-hosts limit (%d)",
				prefix.String(), count.String(), total.String(), maxCIDRHosts)
		}

		hosts, err := scanner.ExpandCIDRPrefix(prefix, port, remaining)
		if err != nil {
			return err
		}
		expandedCIDRHosts += len(hosts)
		for _, h := range hosts {
			addOne(h)
		}
		return nil
	}

	if filePath != "" {
		var r io.Reader
		if filePath == "-" {
			r = stdin
		} else {
			f, err := os.Open(filePath) // #nosec G304 -- the user chooses which target list to read
			if err != nil {
				return nil, err
			}
			defer f.Close()
			r = f
		}
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			if err := add(sc.Text()); err != nil {
				return nil, err
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}

	for _, arg := range positional {
		if err := add(arg); err != nil {
			return nil, err
		}
	}

	return targets, nil
}

const reportWriteBufferSize = 64 * 1024

func writeBuffered(wc io.WriteCloser, fn func(io.Writer) error) (retErr error) {
	defer func() {
		if closeErr := wc.Close(); retErr == nil {
			retErr = closeErr
		}
	}()
	bw := bufio.NewWriterSize(wc, reportWriteBufferSize)
	if err := fn(bw); err != nil {
		return err
	}
	return bw.Flush()
}

func writeOutputFile(path string, fn func(io.Writer) error) error {
	if path == "" {
		return fn(os.Stdout)
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	f, err := os.Create(path) // #nosec G304 -- the user chooses where to write the report
	if err != nil {
		return err
	}
	return writeBuffered(f, fn)
}

func writePrimaryOutput(format, path string, rep *scanner.ScanReport, useColor bool) error {
	return writeOutputFile(path, func(w io.Writer) error {
		switch strings.ToLower(strings.TrimSpace(format)) {
		case "table":
			return report.WriteTable(w, rep, useColor)
		case "json":
			return report.WriteJSON(w, rep)
		case "cbom":
			return report.WriteCBOM(w, rep)
		case "md", "markdown":
			return report.WriteMarkdown(w, rep)
		case "html":
			return report.WriteHTML(w, rep)
		default:
			return fmt.Errorf("unsupported format %q (expected: table, json, cbom, markdown, html)", format)
		}
	})
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	var (
		format      string
		outputPath  string
		jsonOut     string
		mdOut       string
		htmlOut     string
		evidenceDir string
		clientName  string
		authorName  string
		reportTitle string
		noColor     bool
		quiet       bool
	)

	fs.StringVar(&format, "format", "table", "Primary output format: table, json, markdown, html")
	fs.StringVar(&outputPath, "o", "", "Primary output file path")
	fs.StringVar(&outputPath, "output", "", "Primary output file path")
	fs.StringVar(&jsonOut, "json-out", "", "Also write diff JSON to file")
	fs.StringVar(&mdOut, "md-out", "", "Also write Markdown comparison report to file")
	fs.StringVar(&htmlOut, "html-out", "", "Also write print-to-PDF HTML comparison report to file")
	fs.StringVar(&evidenceDir, "evidence-dir", "", "Write full evidence bundle with SHA256SUMS.txt to directory")
	fs.StringVar(&clientName, "client", "", "Organization name")
	fs.StringVar(&authorName, "author", "", "Author or operator name")
	fs.StringVar(&reportTitle, "title", "", "Custom diff report title")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")
	fs.BoolVar(&quiet, "quiet", false, "Suppress informational stderr output")

	rest, err := parseArgs(fs, args)
	if err != nil {
		return 2
	}
	if len(rest) != 2 {
		fmt.Fprintln(os.Stderr, "error: diff requires exactly two positional arguments: <baseline.json> <current.json>")
		return 2
	}

	baselinePath := rest[0]
	currentPath := rest[1]

	baseline, baseSHA, err := diff.LoadReport(baselinePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading baseline report (%s): %v\n", baselinePath, err)
		return 1
	}
	current, currSHA, err := diff.LoadReport(currentPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error loading current report (%s): %v\n", currentPath, err)
		return 1
	}

	dr := diff.Compare(baseline, current, diff.Options{
		ToolName:       toolName,
		ToolVersion:    toolVersion,
		ClientName:     clientName,
		AuthorName:     authorName,
		ReportTitle:    reportTitle,
		BaselineFile:   baselinePath,
		CurrentFile:    currentPath,
		BaselineSHA256: baseSHA,
		CurrentSHA256:  currSHA,
	})

	useColor := !noColor && outputPath == "" && isTerminal(os.Stdout)
	if err := writeDiffOutput(format, outputPath, dr, useColor); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %s diff output: %v\n", format, err)
		return 1
	}

	extras := []struct {
		fmtName string
		path    string
	}{
		{"json", jsonOut},
		{"markdown", mdOut},
		{"html", htmlOut},
	}
	for _, ex := range extras {
		if ex.path == "" {
			continue
		}
		if err := writeDiffOutput(ex.fmtName, ex.path, dr, false); err != nil {
			fmt.Fprintf(os.Stderr, "error writing %s diff artifact (%s): %v\n", ex.fmtName, ex.path, err)
			return 1
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "Wrote %s diff report: %s\n", ex.fmtName, ex.path)
		}
	}

	if evidenceDir != "" {
		if err := report.WriteEvidenceBundle(evidenceDir, baselinePath, currentPath, dr); err != nil {
			fmt.Fprintf(os.Stderr, "error writing evidence bundle (%s): %v\n", evidenceDir, err)
			return 1
		}
		if !quiet {
			fmt.Fprintf(os.Stderr, "Wrote evidence bundle: %s\n", evidenceDir)
		}
	}

	return 0
}

func writeDiffOutput(format, path string, dr *diff.DiffReport, useColor bool) error {
	return writeOutputFile(path, func(w io.Writer) error {
		switch strings.ToLower(strings.TrimSpace(format)) {
		case "table":
			return report.WriteDiffTable(w, dr, useColor)
		case "json":
			return report.WriteDiffJSON(w, dr)
		case "md", "markdown":
			return report.WriteDiffMarkdown(w, dr)
		case "html":
			return report.WriteDiffHTML(w, dr)
		default:
			return fmt.Errorf("unsupported diff format %q (expected: table, json, markdown, html)", format)
		}
	})
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
