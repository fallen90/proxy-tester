package engine

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy-tester/internal/judge"
	"proxy-tester/internal/probe"
	"proxy-tester/internal/report"
	"proxy-tester/internal/types"
)

func startDelayedHTTPProxy(t *testing.T, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	tr := &http.Transport{
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 128,
		IdleConnTimeout:     30 * time.Second,
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				http.Error(w, "connect disabled", http.StatusMethodNotAllowed)
				return
			}
			if delay > 0 {
				time.Sleep(delay)
			}
			req, err := http.NewRequest(r.Method, r.RequestURI, r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			w.WriteHeader(resp.StatusCode)
			buf := bufio.NewReader(resp.Body)
			_, _ = buf.WriteTo(w)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		tr.CloseIdleConnections()
	})
	return ln.Addr().String()
}

func TestEngineEndToEndDedupSortAndReports(t *testing.T) {
	jSrv := httptest.NewServer(judge.NewHandler())
	defer jSrv.Close()

	pool, err := judge.NewPool(context.Background(), judge.Options{
		HTTPJudges:         []string{jSrv.URL + "/azenv.php"},
		CheckAnonymity:     true,
		CalibrationTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	fastAddr := startDelayedHTTPProxy(t, 10*time.Millisecond)
	medAddr := startDelayedHTTPProxy(t, 120*time.Millisecond)
	slowAddr := startDelayedHTTPProxy(t, 350*time.Millisecond)

	// Closed port for dead proxy
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := closedLn.Addr().String()
	closedLn.Close()

	inputText := strings.Join([]string{
		"# sample proxy list",
		"http://" + slowAddr,
		"http://" + fastAddr,
		"http://" + medAddr,
		fastAddr, // auto-detect duplicate of fastAddr!
		"http://" + deadAddr,
		"invalid-line",
	}, "\n")

	tmpDir := t.TempDir()
	txtPath := filepath.Join(tmpDir, "valid.txt")
	htmlPath := filepath.Join(tmpDir, "report.html")
	jsonPath := filepath.Join(tmpDir, "report.json")

	res, err := Run(context.Background(), RunConfig{
		InputReader:   strings.NewReader(inputText),
		DefaultScheme: types.ProtoAuto,
		Concurrency:   0, // auto-scale!
		ProbeConfig: &probe.Config{
			Timeout:            2 * time.Second,
			MaxLatency:         250 * time.Millisecond, // should reject slowAddr (350ms)!
			FastClose:          true,
			InsecureTargetTLS:  true,
			TargetSessionCache: tls.NewLRUClientSessionCache(64),
		},
		JudgePool:   pool,
		EnableGeoIP: false,
		OutputTXT:   txtPath,
		OutputHTML:  htmlPath,
		OutputJSON:  jsonPath,
	})
	if err != nil {
		t.Fatalf("Engine Run error: %v", err)
	}

	if res.Summary.ValidCount != 2 {
		t.Fatalf("ValidCount = %d, want 2 (fast & med, with slow rejected and fast deduped)", res.Summary.ValidCount)
	}
	if res.ValidResults[0].Spec.Addr != fastAddr || res.ValidResults[1].Spec.Addr != medAddr {
		t.Fatalf("expected sorted fastest-to-slowest [%s, %s], got [%s (%.1fms), %s (%.1fms)]",
			fastAddr, medAddr,
			res.ValidResults[0].Spec.Addr, res.ValidResults[0].LatencyMs,
			res.ValidResults[1].Spec.Addr, res.ValidResults[1].LatencyMs)
	}
	if res.Summary.DuplicateOutputs < 1 {
		t.Fatalf("expected DuplicateOutputs >= 1 (http://fast + bare fast), got %d", res.Summary.DuplicateOutputs)
	}

	if err := report.WriteTXT(txtPath, res.ValidResults, "uri"); err != nil {
		t.Fatal(err)
	}
	if err := report.WriteJSON(jsonPath, res.Summary, res.ValidResults, res.AllResults); err != nil {
		t.Fatal(err)
	}
	if err := report.WriteHTML(htmlPath, res.Summary, res.ValidResults, res.AllResults, 5000, false); err != nil {
		t.Fatal(err)
	}

	txtBytes, err := os.ReadFile(txtPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(txtBytes)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines in valid.txt, got %d:\n%s", len(lines), string(txtBytes))
	}
	if lines[0] != "http://"+fastAddr || lines[1] != "http://"+medAddr {
		t.Fatalf("unexpected valid.txt contents:\n%s", string(txtBytes))
	}

	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "Proxy Tester Execution Report") || !strings.Contains(htmlStr, fastAddr) {
		t.Fatalf("HTML report missing expected sections")
	}
}

func TestHighConcurrencyBatchNoPortExhaustion(t *testing.T) {
	// Spread 600 proxies across 12 local judges and 12 proxy backends so macOS somaxconn=128 per-port listen queue isn't bottlenecked even when all test packages run in parallel.
	var judgeURLs []string
	for i := 0; i < 12; i++ {
		jSrv := httptest.NewServer(judge.NewHandler())
		defer jSrv.Close()
		judgeURLs = append(judgeURLs, jSrv.URL+"/azenv.php")
	}

	pool, err := judge.NewPool(context.Background(), judge.Options{
		HTTPJudges:         judgeURLs,
		CheckAnonymity:     true,
		CalibrationTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	proxies := make([]string, 12)
	for i := 0; i < 12; i++ {
		proxies[i] = startDelayedHTTPProxy(t, time.Duration(2+(i%6)*2)*time.Millisecond)
	}

	var sb strings.Builder
	for i := 0; i < 50; i++ {
		for pIdx, addr := range proxies {
			sb.WriteString("http://u")
			sb.WriteByte(byte('a' + pIdx))
			sb.WriteByte(byte('a' + i%26))
			sb.WriteByte(byte('0' + (i/26)%10))
			sb.WriteString(":p@")
			sb.WriteString(addr)
			sb.WriteByte('\n')
		}
	}

	start := time.Now()
	res, err := Run(context.Background(), RunConfig{
		InputReader:   strings.NewReader(sb.String()),
		DefaultScheme: types.ProtoAuto,
		Concurrency:   0,
		ProbeConfig: &probe.Config{
			Timeout:            2 * time.Second,
			MaxLatency:         2 * time.Second,
			FastClose:          true,
			FirstMatchOnly:     true,
			InsecureTargetTLS:  true,
			TargetSessionCache: tls.NewLRUClientSessionCache(128),
		},
		JudgePool:   pool,
		EnableGeoIP: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	t.Logf("Tested %d unique proxies in %s (%.1f/s), valid=%d",
		res.Summary.UniqueTested, elapsed, res.Summary.ThroughputPerSec, res.Summary.ValidCount)
	if res.Summary.ValidCount != res.Summary.UniqueTested {
		t.Fatalf("expected all %d valid, got %d (failures=%v)",
			res.Summary.UniqueTested, res.Summary.ValidCount, res.Summary.FailureCounts)
	}
}
