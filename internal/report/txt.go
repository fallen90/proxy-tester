package report

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"proxy-tester/internal/types"
)

// WriteTXT writes deduplicated, speed-sorted valid proxies line-by-line to path.
func WriteTXT(path string, valid []types.ProbeResult, format string) error {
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

	w := bufio.NewWriterSize(f, 64*1024)
	for _, r := range valid {
		var line string
		switch strings.ToLower(format) {
		case "raw":
			line = r.Spec.FormatHostPort(true)
		case "detailed":
			country := "-"
			if r.Geo != nil && r.Geo.CountryCode != "" {
				country = r.Geo.CountryCode
			}
			exitIP := r.ExitIP
			if exitIP == "" {
				exitIP = "-"
			}
			line = fmt.Sprintf("%s\t%.2fms\t%s\t%s\thttps=%t\texit=%s\t%s",
				r.NormalizedURI, r.LatencyMs, r.Protocol, r.Anonymity, r.SupportsHTTPS, exitIP, country)
		default: // "uri"
			line = r.NormalizedURI
		}
		if _, err := w.WriteString(line); err != nil {
			return err
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return w.Flush()
}
