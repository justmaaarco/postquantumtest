package report

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

// CycloneDX 1.6 CBOM (Cryptographic Bill of Materials) structures.
// Spec reference: https://cyclonedx.org/docs/1.6/json/

type cbomDocument struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cbomMetadata    `json:"metadata"`
	Components   []cbomComponent `json:"components"`
}

type cbomMetadata struct {
	Timestamp string          `json:"timestamp"`
	Tools     cbomTools       `json:"tools"`
	Component *cbomMetaTarget `json:"component,omitempty"`
	Authors   []cbomAuthor    `json:"authors,omitempty"`
}

type cbomTools struct {
	Components []cbomToolComponent `json:"components"`
}

type cbomToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type cbomMetaTarget struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

type cbomAuthor struct {
	Name string `json:"name"`
}

type cbomComponent struct {
	BOMRef           string         `json:"bom-ref"`
	Type             string         `json:"type"`
	Name             string         `json:"name"`
	Version          string         `json:"version,omitempty"`
	Description      string         `json:"description,omitempty"`
	CryptoProperties *cryptoProps   `json:"cryptoProperties,omitempty"`
	Properties       []cbomProperty `json:"properties,omitempty"`
}

type cbomProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cryptoProps struct {
	AssetType             string            `json:"assetType"`
	AlgorithmProperties   *algorithmProps   `json:"algorithmProperties,omitempty"`
	CertificateProperties *certificateProps `json:"certificateProperties,omitempty"`
	ProtocolProperties    *protocolProps    `json:"protocolProperties,omitempty"`
}

type algorithmProps struct {
	Primitive                string   `json:"primitive"`
	ParameterSetIdentifier   string   `json:"parameterSetIdentifier,omitempty"`
	CryptoFunctions          []string `json:"cryptoFunctions,omitempty"`
	ClassicalSecurityLevel   int      `json:"classicalSecurityLevel,omitempty"`
	NistQuantumSecurityLevel int      `json:"nistQuantumSecurityLevel"`
}

// certificateProps has only fields from the 1.6 schema, which rejects any others. The certificate's
// state (a 1.7 field) and signature algorithm (1.6 expects a reference to another component, not a
// name) are written as component properties instead.
type certificateProps struct {
	SubjectName       string `json:"subjectName"`
	IssuerName        string `json:"issuerName"`
	NotValidBefore    string `json:"notValidBefore"`
	NotValidAfter     string `json:"notValidAfter"`
	CertificateFormat string `json:"certificateFormat"`
}

type protocolProps struct {
	Type           string            `json:"type"`
	Version        string            `json:"version"`
	CipherSuites   []cbomCipherSuite `json:"cipherSuites,omitempty"`
	CryptoRefArray []string          `json:"cryptoRefArray,omitempty"`
}

type cbomCipherSuite struct {
	Name string `json:"name"`
}

// WriteCBOM writes a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document.
func WriteCBOM(w io.Writer, rep *scanner.ScanReport) error {
	doc := cbomDocument{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + newUUIDv4(),
		Version:      1,
		Metadata: cbomMetadata{
			Timestamp: rep.CompletedAt.UTC().Format(time.RFC3339),
			Tools: cbomTools{
				Components: []cbomToolComponent{
					{
						Type:    "application",
						Name:    rep.ToolName,
						Version: rep.ToolVersion,
					},
				},
			},
		},
		Components: make([]cbomComponent, 0, len(rep.Results)*3),
	}

	if rep.ClientName != "" {
		doc.Metadata.Component = &cbomMetaTarget{
			Type: "application",
			Name: rep.ClientName,
		}
	}
	if rep.AuthorName != "" {
		doc.Metadata.Authors = []cbomAuthor{{Name: rep.AuthorName}}
	}

	for i, r := range rep.Results {
		if r.Status == scanner.StatusUnreachable {
			continue
		}

		endpointID := fmt.Sprintf("endpoint-%d-%s", i+1, sanitizeRef(r.Address))
		var cryptoRefs []string

		// 1. Key Exchange Algorithm Asset
		if r.KeyExchange != "" {
			kexRef := endpointID + "-kex"
			cryptoRefs = append(cryptoRefs, kexRef)
			kexProps := []cbomProperty{
				{Name: "postquantumtestio:endpoint", Value: r.Address},
				{Name: "postquantumtestio:pqc_ready", Value: fmt.Sprintf("%t", r.PQCReady)},
				{Name: "postquantumtestio:pqc_supported_when_forced", Value: fmt.Sprintf("%t", r.PQCSupportedWhenForced)},
				{Name: "postquantumtestio:hybrid_clienthello_intolerant", Value: fmt.Sprintf("%t", r.HybridClientHelloIntolerant)},
			}
			if r.ForcedPQCKeyExchange != "" {
				kexProps = append(kexProps, cbomProperty{Name: "postquantumtestio:forced_pqc_group", Value: r.ForcedPQCKeyExchange})
			}
			doc.Components = append(doc.Components, cbomComponent{
				BOMRef:           kexRef,
				Type:             "cryptographic-asset",
				Name:             r.KeyExchange,
				Description:      fmt.Sprintf("Negotiated TLS key exchange on %s", r.Address),
				CryptoProperties: buildKEXCryptoProps(r.KeyExchange),
				Properties:       kexProps,
			})
		}

		// 2. X.509 Certificate Asset
		if r.Certificate != nil {
			certRef := endpointID + "-cert"
			cryptoRefs = append(cryptoRefs, certRef)
			state := "active"
			if r.Certificate.IsExpired {
				state = "expired"
			}
			doc.Components = append(doc.Components, cbomComponent{
				BOMRef:      certRef,
				Type:        "cryptographic-asset",
				Name:        fmt.Sprintf("X.509 Certificate (%s)", r.Certificate.Subject),
				Description: fmt.Sprintf("Leaf TLS certificate served by %s", r.Address),
				CryptoProperties: &cryptoProps{
					AssetType: "certificate",
					CertificateProperties: &certificateProps{
						SubjectName:       r.Certificate.Subject,
						IssuerName:        r.Certificate.Issuer,
						NotValidBefore:    r.Certificate.NotBefore.UTC().Format(time.RFC3339),
						NotValidAfter:     r.Certificate.NotAfter.UTC().Format(time.RFC3339),
						CertificateFormat: "X.509",
					},
				},
				Properties: []cbomProperty{
					{Name: "postquantumtestio:endpoint", Value: r.Address},
					{Name: "postquantumtestio:certificate_state", Value: state},
					{Name: "postquantumtestio:signature_algorithm", Value: r.Certificate.SignatureAlgorithm},
					{Name: "postquantumtestio:public_key_algorithm", Value: r.Certificate.PublicKeyAlgorithm},
					{Name: "postquantumtestio:public_key_bits", Value: fmt.Sprintf("%d", r.Certificate.KeySizeBits)},
					{Name: "postquantumtestio:chain_valid", Value: fmt.Sprintf("%t", r.Certificate.ChainValid)},
					{Name: "postquantumtestio:sha256_fingerprint", Value: r.Certificate.SHA256Fingerprint},
				},
			})
		}

		// 3. TLS Protocol Asset
		protoVersion := strings.TrimPrefix(r.TLSVersion, "TLS ")
		var suites []cbomCipherSuite
		if r.CipherSuite != "" {
			suites = append(suites, cbomCipherSuite{Name: r.CipherSuite})
		}
		doc.Components = append(doc.Components, cbomComponent{
			BOMRef:      endpointID + "-tls",
			Type:        "cryptographic-asset",
			Name:        fmt.Sprintf("%s (%s)", r.TLSVersion, r.Address),
			Version:     protoVersion,
			Description: fmt.Sprintf("Observed TLS service endpoint %s (Grade %s)", r.Address, r.Grade),
			CryptoProperties: &cryptoProps{
				AssetType: "protocol",
				ProtocolProperties: &protocolProps{
					Type:           "tls",
					Version:        protoVersion,
					CipherSuites:   suites,
					CryptoRefArray: cryptoRefs,
				},
			},
			Properties: []cbomProperty{
				{Name: "postquantumtestio:endpoint", Value: r.Address},
				{Name: "postquantumtestio:grade", Value: r.Grade},
				{Name: "postquantumtestio:status", Value: string(r.Status)},
				{Name: "postquantumtestio:pqc_probe_failure_kind", Value: string(r.PQCProbe.FailureKind)},
			},
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func buildKEXCryptoProps(kex string) *cryptoProps {
	switch kex {
	case "X25519MLKEM768":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "kem",
				ParameterSetIdentifier:   "768",
				CryptoFunctions:          []string{"encapsulate", "decapsulate", "keygen"},
				ClassicalSecurityLevel:   128,
				NistQuantumSecurityLevel: 3, // ML-KEM-768 = NIST Category 3
			},
		}
	case "SecP256r1MLKEM768":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "kem",
				ParameterSetIdentifier:   "768",
				CryptoFunctions:          []string{"encapsulate", "decapsulate", "keygen"},
				ClassicalSecurityLevel:   128,
				NistQuantumSecurityLevel: 3, // FIPS P-256 + ML-KEM-768 = NIST Category 3
			},
		}
	case "SecP384r1MLKEM1024":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "kem",
				ParameterSetIdentifier:   "1024",
				CryptoFunctions:          []string{"encapsulate", "decapsulate", "keygen"},
				ClassicalSecurityLevel:   192,
				NistQuantumSecurityLevel: 5, // CNSA 2.0 P-384 + ML-KEM-1024 = NIST Category 5
			},
		}
	case "MLKEM1024":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "kem",
				ParameterSetIdentifier:   "1024",
				CryptoFunctions:          []string{"encapsulate", "decapsulate", "keygen"},
				ClassicalSecurityLevel:   256,
				NistQuantumSecurityLevel: 5, // Pure ML-KEM-1024 = NIST Category 5
			},
		}
	case "X25519":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "key-agree",
				ParameterSetIdentifier:   "25519",
				CryptoFunctions:          []string{"keygen"},
				ClassicalSecurityLevel:   128,
				NistQuantumSecurityLevel: 0,
			},
		}
	case "P-256":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "key-agree",
				ParameterSetIdentifier:   "256",
				CryptoFunctions:          []string{"keygen"},
				ClassicalSecurityLevel:   128,
				NistQuantumSecurityLevel: 0,
			},
		}
	case "P-384":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "key-agree",
				ParameterSetIdentifier:   "384",
				CryptoFunctions:          []string{"keygen"},
				ClassicalSecurityLevel:   192,
				NistQuantumSecurityLevel: 0,
			},
		}
	case "P-521":
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "key-agree",
				ParameterSetIdentifier:   "521",
				CryptoFunctions:          []string{"keygen"},
				ClassicalSecurityLevel:   256,
				NistQuantumSecurityLevel: 0,
			},
		}
	default:
		return &cryptoProps{
			AssetType: "algorithm",
			AlgorithmProperties: &algorithmProps{
				Primitive:                "other",
				NistQuantumSecurityLevel: 0,
			},
		}
	}
}

func sanitizeRef(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
