package report

import (
	"encoding/json"
	"os"
	"path/filepath"

	"proxy-tester/internal/types"
)

// FullJSONReport is the machine-readable full run report.
type FullJSONReport struct {
	Summary types.ReportSummary `json:"summary"`
	Valid   []types.ProbeResult `json:"valid"`
	All     []types.ProbeResult `json:"all"`
}

// WriteJSON saves the complete proxy run report to a JSON file.
func WriteJSON(path string, summary types.ReportSummary, valid, all []types.ProbeResult) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(FullJSONReport{
		Summary: summary,
		Valid:   valid,
		All:     all,
	})
}
