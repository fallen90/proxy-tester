package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxy-tester/internal/judge"
)

func startLocalHTTPProxy(t *testing.T, injectHeader string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "connect disabled", http.StatusMethodNotAllowed)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if injectHeader != "" {
			if k, v, ok := strings.Cut(injectHeader, ":"); ok {
				req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestCLIEndToEndWithLocalJudge(t *testing.T) {
	jSrv := httptest.NewServer(judge.NewHandler())
	defer jSrv.Close()

	dir := t.TempDir()
	inPath := filepath.Join(dir, "proxies.txt")
	outTXT := filepath.Join(dir, "out.txt")
	outHTML := filepath.Join(dir, "out.html")
	outJSON := filepath.Join(dir, "out.json")

	// Empty-ish file with invalid/unreachable entries to verify full CLI pipeline & report writing
	err := os.WriteFile(inPath, []byte("# comment\n127.0.0.1:1\n"), 0o644)
	if err != nil {
		t.Fatal(err)
	}

	code := runCheckCommand([]string{
		inPath,
		"-o", outTXT,
		"--html", outHTML,
		"--json", outJSON,
		"-t", "500ms",
		"--max-latency", "500ms",
		"--min-latency", "1ms",
		"--judge", jSrv.URL + "/azenv.php",
		"--no-geoip",
		"-q",
	})
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}

	for _, p := range []string{outTXT, outHTML, outJSON} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected output file %s to exist: %v", p, err)
		}
	}

	htmlBytes, err := os.ReadFile(outHTML)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "Proxy Tester Execution Report") {
		t.Fatalf("unexpected HTML output")
	}
}

func TestCLIMissingInputReturns2(t *testing.T) {
	if code := runCheckCommand([]string{}); code != 2 {
		t.Fatalf("expected exit code 2 on missing input, got %d", code)
	}
}

func TestCLIFiltersTransparentByDefaultAndAllowsOverride(t *testing.T) {
	jSrv := httptest.NewServer(judge.NewHandler())
	defer jSrv.Close()

	eliteAddr := startLocalHTTPProxy(t, "")
	transAddr := startLocalHTTPProxy(t, "X-Forwarded-For: 127.0.0.1")

	dir := t.TempDir()
	inPath := filepath.Join(dir, "proxies.txt")
	if err := os.WriteFile(inPath, []byte("http://"+eliteAddr+"\nhttp://"+transAddr+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Default run must filter out transparent proxy
	outTXTDefault := filepath.Join(dir, "valid_default.txt")
	outHTMLDefault := filepath.Join(dir, "report_default.html")
	outJSONDefault := filepath.Join(dir, "report_default.json")
	if code := runCheckCommand([]string{
		inPath,
		"-o", outTXTDefault,
		"--html", outHTMLDefault,
		"--json", outJSONDefault,
		"-t", "1s",
		"--judge", jSrv.URL + "/azenv.php",
		"--no-geoip",
		"-q",
	}); code != 0 {
		t.Fatalf("default run exit code = %d, want 0", code)
	}

	txtBytes, err := os.ReadFile(outTXTDefault)
	if err != nil {
		t.Fatal(err)
	}
	txtStr := string(txtBytes)
	if !strings.Contains(txtStr, eliteAddr) || strings.Contains(txtStr, transAddr) {
		t.Fatalf("expected only elite proxy in default output, got:\n%s", txtStr)
	}

	jsonBytes, err := os.ReadFile(outJSONDefault)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Summary struct {
			ValidCount    int64            `json:"valid_count"`
			FailureCounts map[string]int64 `json:"failure_counts"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Summary.ValidCount != 1 || parsed.Summary.FailureCounts["transparent"] != 1 {
		t.Fatalf("expected valid=1 and failure_counts[transparent]=1, got %+v", parsed.Summary)
	}

	// --allow-transparent keeps both
	outTXTAllow := filepath.Join(dir, "valid_allow.txt")
	outHTMLAllow := filepath.Join(dir, "report_allow.html")
	if code := runCheckCommand([]string{
		inPath,
		"-o", outTXTAllow,
		"--html", outHTMLAllow,
		"--allow-transparent",
		"-t", "1s",
		"--judge", jSrv.URL + "/azenv.php",
		"--no-geoip",
		"-q",
	}); code != 0 {
		t.Fatalf("allow-transparent run exit code = %d, want 0", code)
	}

	allowBytes, err := os.ReadFile(outTXTAllow)
	if err != nil {
		t.Fatal(err)
	}
	allowStr := string(allowBytes)
	if !strings.Contains(allowStr, eliteAddr) || !strings.Contains(allowStr, transAddr) {
		t.Fatalf("expected both elite and transparent proxies with --allow-transparent, got:\n%s", allowStr)
	}
}
