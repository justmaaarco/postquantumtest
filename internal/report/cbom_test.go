package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// The CycloneDX 1.6 schema rejects unknown certificate fields, and a "Ref" must name a component in
// the same document.
func TestWriteCBOMMatchesCycloneDX16(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCBOM(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteCBOM error: %v", err)
	}
	var doc struct {
		Components []struct {
			BOMRef           string                     `json:"bom-ref"`
			CryptoProperties map[string]json.RawMessage `json:"cryptoProperties"`
			Properties       []cbomProperty             `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid CBOM JSON: %v", err)
	}

	refs := map[string]bool{}
	for _, c := range doc.Components {
		if refs[c.BOMRef] {
			t.Errorf("bom-ref %q is used twice", c.BOMRef)
		}
		refs[c.BOMRef] = true
	}

	allowed := map[string]bool{
		"subjectName": true, "issuerName": true, "notValidBefore": true, "notValidAfter": true,
		"signatureAlgorithmRef": true, "subjectPublicKeyRef": true, "certificateFormat": true, "certificateExtension": true,
	}
	certificates := 0
	for _, c := range doc.Components {
		if raw, ok := c.CryptoProperties["certificateProperties"]; ok {
			certificates++
			var fields map[string]string
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatalf("%s: certificateProperties: %v", c.BOMRef, err)
			}
			for name, value := range fields {
				if !allowed[name] {
					t.Errorf("%s: certificateProperties.%s is not in CycloneDX 1.6", c.BOMRef, name)
				}
				if strings.HasSuffix(name, "Ref") && !refs[value] {
					t.Errorf("%s: %s refers to %q, which is not a component", c.BOMRef, name, value)
				}
			}
			properties := map[string]string{}
			for _, p := range c.Properties {
				properties[p.Name] = p.Value
			}
			for _, name := range []string{"postquantumtestio:certificate_state", "postquantumtestio:signature_algorithm"} {
				if properties[name] == "" {
					t.Errorf("%s: missing property %s", c.BOMRef, name)
				}
			}
		}
		if raw, ok := c.CryptoProperties["protocolProperties"]; ok {
			var protocol struct {
				CryptoRefArray []string `json:"cryptoRefArray"`
			}
			if err := json.Unmarshal(raw, &protocol); err != nil {
				t.Fatalf("%s: protocolProperties: %v", c.BOMRef, err)
			}
			for _, ref := range protocol.CryptoRefArray {
				if !refs[ref] {
					t.Errorf("%s: cryptoRefArray refers to %q, which is not a component", c.BOMRef, ref)
				}
			}
		}
	}
	if certificates == 0 {
		t.Fatal("the sample report has no certificate to check")
	}
}
