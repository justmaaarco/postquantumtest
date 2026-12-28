package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteHTML_AccessibilityStructure(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteHTML(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteHTML error: %v", err)
	}
	out := buf.String()

	required := []string{
		`<a class="skip-link" href="#main-content">Skip to main content</a>`,
		`<main id="main-content" tabindex="-1">`,
		`</main>`,
		`<section class="kpi-section" aria-labelledby="kpi-heading">`,
		`<h2 id="kpi-heading" class="sr-only">`,
		`<dl class="grid">`,
		`<dt class="label">`,
		`<dd class="value">`,
		`<div class="table-wrap" tabindex="0" role="region" aria-labelledby="inventory-heading">`,
		`<caption class="sr-only">Endpoint Cryptographic Inventory</caption>`,
		`<th scope="col">Endpoint</th>`,
		`<th scope="col">Certificate</th>`,
		`<th scope="row"><code>pqc.example.com:443</code></th>`,
		`<h3 class="finding-title">`,
		`overflow-wrap: anywhere;`,
	}
	for _, want := range required {
		if !strings.Contains(out, want) {
			t.Errorf("WriteHTML output missing %q", want)
		}
	}

	forbidden := []string{
		`<div class="finding-title">`,
		`<script`,
	}
	for _, bad := range forbidden {
		if strings.Contains(out, bad) {
			t.Errorf("WriteHTML output unexpectedly contains %q", bad)
		}
	}
}

func TestWriteDiffHTML_AccessibilityStructure(t *testing.T) {
	dr, _, _ := sampleDiff(t)

	var buf bytes.Buffer
	if err := WriteDiffHTML(&buf, dr); err != nil {
		t.Fatalf("WriteDiffHTML error: %v", err)
	}
	out := buf.String()

	required := []string{
		`<a class="skip-link" href="#main-content">Skip to main content</a>`,
		`<main id="main-content" tabindex="-1">`,
		`</main>`,
		`<section class="kpi-section" aria-labelledby="diff-kpi-heading">`,
		`<h2 id="diff-kpi-heading" class="sr-only">`,
		`<dl class="grid">`,
		`<dt class="label">`,
		`<dd class="value">`,
		`<div class="table-wrap" tabindex="0" role="region" aria-labelledby="comparison-heading">`,
		`<caption class="sr-only">Endpoint Comparison</caption>`,
		`<th scope="col">Endpoint</th>`,
		`<th scope="col">Details</th>`,
		`<th scope="row"><code>portal.example.org:443</code></th>`,
		`overflow-wrap: anywhere;`,
	}
	for _, want := range required {
		if !strings.Contains(out, want) {
			t.Errorf("WriteDiffHTML output missing %q", want)
		}
	}

	if strings.Contains(out, `<script`) {
		t.Errorf("WriteDiffHTML output unexpectedly contains <script tag")
	}
}
