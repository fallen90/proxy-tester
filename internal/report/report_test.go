package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-tester/internal/types"
)

func TestReportFormatsAndHTMLXSSSafety(t *testing.T) {
	dir := t.TempDir()
	spec := types.ProxySpec{
		RawLine:  "socks5://user:pass@1.2.3.4:1080",
		Scheme:   types.ProtoSOCKS5,
		Host:     "1.2.3.4",
		Port:     "1080",
		Username: "user",
		Password: "pass",
		HasAuth:  true,
		Addr:     "1.2.3.4:1080",
	}
	valid := []types.ProbeResult{
		{
			Spec:           spec,
			Input:          spec.RawLine,
			NormalizedURI:  "socks5://user:pass@1.2.3.4:1080",
			HostPort:       "user:pass@1.2.3.4:1080",
			HasAuth:        true,
			Username:       "user",
			Working:        true,
			Protocol:       types.ProtoSOCKS5,
			SupportsSOCKS5: true,
			Anonymity:      types.AnonElite,
			ExitIP:         "1.2.3.4",
			LatencyMs:      42.5,
			TCPMs:          12.1,
			Geo:            &types.GeoInfo{CountryCode: "US", Country: "United States", ISP: "TestNet"},
		},
	}
	dead := []types.ProbeResult{
		{
			Input:         "9.9.9.9:8080",
			Working:       false,
			FailureReason: types.FailBadResponse,
			ErrorDetail:   "</script><img src=x onerror=alert(1)>",
		},
	}
	all := append(append([]types.ProbeResult(nil), valid...), dead...)
	summary := types.ReportSummary{
		StartedAt:       time.Now(),
		UniqueTested:    2,
		ValidCount:      1,
		RejectedCount:   1,
		TimeoutMs:       3000,
		MaxLatencyMs:    3000,
		ProtocolCounts:  map[string]int64{"socks5": 1},
		AnonymityCounts: map[string]int64{"elite": 1},
		FailureCounts:   map[string]int64{"bad_judge_response": 1},
	}

	txtPath := filepath.Join(dir, "out.txt")
	if err := WriteTXT(txtPath, valid, "detailed"); err != nil {
		t.Fatal(err)
	}
	txtData, _ := os.ReadFile(txtPath)
	if !strings.Contains(string(txtData), "socks5://user:pass@1.2.3.4:1080\t42.50ms\tsocks5\telite") {
		t.Fatalf("unexpected detailed txt: %s", string(txtData))
	}

	htmlPath := filepath.Join(dir, "report.html")
	if err := WriteHTML(htmlPath, summary, valid, all, 5000, true); err != nil {
		t.Fatal(err)
	}
	htmlData, _ := os.ReadFile(htmlPath)
	htmlStr := string(htmlData)
	// Raw </script> must not appear inside JSON payload
	if strings.Contains(htmlStr, "</script><img") {
		t.Fatalf("unescaped XSS payload found in HTML output")
	}
	// Auth should be redacted when redactAuth=true
	if strings.Contains(htmlStr, "user:pass@1.2.3.4:1080") {
		t.Fatalf("expected auth to be redacted in HTML report")
	}
}
