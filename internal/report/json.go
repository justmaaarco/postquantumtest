package report

import (
	"encoding/json"
	"io"

	"github.com/justmaaarco/postquantumtest/internal/scanner"
)

// WriteJSON serializes the complete ScanReport as indented JSON.
func WriteJSON(w io.Writer, rep *scanner.ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
