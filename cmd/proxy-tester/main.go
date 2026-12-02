package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"proxy-tester/internal/engine"
	"proxy-tester/internal/judge"
	"proxy-tester/internal/probe"
	"proxy-tester/internal/report"
	"proxy-tester/internal/syslimit"
	"proxy-tester/internal/types"
)

var version = "1.0.0"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "judge" {
		runJudgeCommand(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Printf("proxy-tester v%s\n", version)
		return
	}

	os.Exit(runCheckCommand(os.Args[1:]))
}

func runJudgeCommand(args []string) {
	fs := flag.NewFlagSet("judge", flag.ExitOnError)
	listen := fs.String("listen", ":8080", "Listen address (host:port)")
	useTLS := fs.Bool("tls", false, "Serve HTTPS with an auto-generated self-signed TLS certificate")
	_ = fs.Parse(args)

	scheme := "http"
	if *useTLS {
		scheme = "https"
	}
	fmt.Printf("Starting built-in proxy judge on %s://%s (AZENV + /get JSON + /generate_204)\n", scheme, *listen)
	if err := judge.Serve(*listen, *useTLS); err != nil {
		fmt.Fprintf(os.Stderr, "judge server error: %v\n", err)
		os.Exit(1)
	}
}

func runCheckCommand(args []string) int {
	// Support both `proxy-tester proxies.txt -o out.txt` and `proxy-tester -i proxies.txt -o out.txt`
	var leadingInput string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingInput = args[0]
		parseArgs = args[1:]
	}

	fs := flag.NewFlagSet("proxy-tester", flag.ContinueOnError)
	inputFlag := fs.String("i", "", "Input proxy list file path (or '-' for stdin)")
	inputLong := fs.String("input", "", "Input proxy list file path (or '-' for stdin)")
	outputTXT := fs.String("o", "valid_proxies.txt", "Output .txt file for valid deduped proxies sorted fastest-to-slowest")
	outputLong := fs.String("output", "", "Output .txt file (alias for -o)")
	outputFmt := fs.String("output-format", "uri", "Output .txt line format: uri | raw | detailed")
	outputHTML := fs.String("html", "proxy_report.html", "Output .html full report file path")
	outputJSON := fs.String("json", "", "Optional output .json full report file path")
	timeout := fs.Duration("t", 4*time.Second, "Max timeout per proxy check (if exceeded, proxy is rejected)")
	timeoutLong := fs.Duration("timeout", 0, "Max timeout per proxy check (alias for -t)")
	maxLatency := fs.Duration("max-latency", 0, "Maximum response latency to be considered live/valid (defaults to --timeout)")
	minLatency := fs.Duration("min-latency", 0, "Minimum response latency floor to be considered live/valid")
	concurrency := fs.Int("c", 0, "Parallel workers (0 = auto-scale to system maximum)")
	concurrencyLong := fs.Int("concurrency", -1, "Parallel workers (alias for -c)")
	schemeFlag := fs.String("scheme", "auto", "Default scheme when missing: auto | http | https | socks4 | socks5 | socks")
	judgesFlag := fs.String("judge", "", "Comma-separated custom judge URLs (HTTP and/or HTTPS)")
	noAnon := fs.Bool("no-anonymity", false, "Skip anonymity header checks and use fast 204/trace endpoints")
	allowTransparent := fs.Bool("allow-transparent", false, "Include transparent proxies (by default transparent proxies leaking client IP are filtered out)")
	noGeoIP := fs.Bool("no-geoip", false, "Skip post-scan batch GeoIP lookup")
	firstMatch := fs.Bool("first-match", false, "Cancel sibling probes immediately on first valid protocol")
	probeAll := fs.Bool("probe-all", false, "Wait full timeout budget to detect every protocol on the same port")
	remoteDNS := fs.Bool("remote-dns", false, "Force proxy-side DNS resolution instead of pre-resolved IPv4")
	fastClose := fs.Bool("fast-close", true, "Use SO_LINGER=0 RST close to avoid TIME_WAIT ephemeral port exhaustion")
	insecure := fs.Bool("insecure", false, "Skip TLS verification on HTTPS judge targets")
	strictProxyTLS := fs.Bool("strict-proxy-tls", false, "Require trusted TLS certificate on https:// TLS-wrapped proxies")
	redactAuth := fs.Bool("redact-auth", false, "Redact inline credentials from HTML report")
	htmlMaxDead := fs.Int("html-max-dead", 5000, "Max rejected rows embedded in HTML explorer table")
	quiet := fs.Bool("q", false, "Quiet mode (suppress progress & summary)")
	quietLong := fs.Bool("quiet", false, "Quiet mode (alias for -q)")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `proxy-tester v%s — Ultra-fast pure-Go multi-protocol proxy validator & reporter

Usage:
  proxy-tester [proxies.txt] [flags]
  proxy-tester -i proxies.txt -o valid.txt --html report.html
  proxy-tester judge --listen :8080 [--tls]

Flags:
`, version)
		fs.PrintDefaults()
	}

	if err := fs.Parse(parseArgs); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}

	inputPath := leadingInput
	if *inputLong != "" {
		inputPath = *inputLong
	} else if *inputFlag != "" {
		inputPath = *inputFlag
	} else if inputPath == "" && fs.NArg() > 0 {
		inputPath = fs.Arg(0)
	}
	if inputPath == "" {
		fs.Usage()
		fmt.Fprintln(os.Stderr, "\nError: input proxy file is required (pass a file path or -i - for stdin)")
		return 2
	}

	txtPath := *outputTXT
	if *outputLong != "" {
		txtPath = *outputLong
	}

	effTimeout := *timeout
	if *timeoutLong > 0 {
		effTimeout = *timeoutLong
	}
	if effTimeout <= 0 {
		effTimeout = 4 * time.Second
	}

	effMaxLat := *maxLatency
	if effMaxLat <= 0 {
		effMaxLat = effTimeout
	}
	if effMaxLat > effTimeout {
		effMaxLat = effTimeout
	}

	effConc := *concurrency
	if *concurrencyLong >= 0 {
		effConc = *concurrencyLong
	}

	defScheme := types.Protocol(strings.ToLower(strings.TrimSpace(*schemeFlag)))
	switch defScheme {
	case types.ProtoAuto, types.ProtoHTTP, types.ProtoHTTPS, types.ProtoSOCKS4, types.ProtoSOCKS4a, types.ProtoSOCKS5, types.ProtoSOCKS5h, types.ProtoSOCKS:
	default:
		fmt.Fprintf(os.Stderr, "Error: unsupported --scheme %q\n", *schemeFlag)
		return 2
	}

	isQuiet := *quiet || *quietLong

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Parse optional custom judge URLs
	var httpJudges, httpsJudges []string
	if strings.TrimSpace(*judgesFlag) != "" {
		for _, raw := range strings.Split(*judgesFlag, ",") {
			u := strings.TrimSpace(raw)
			if u == "" {
				continue
			}
			if strings.HasPrefix(strings.ToLower(u), "https://") {
				httpsJudges = append(httpsJudges, u)
			} else if strings.HasPrefix(strings.ToLower(u), "http://") {
				httpJudges = append(httpJudges, u)
			}
		}
	}

	// Quick pre-flight system display & judge calibration
	if !isQuiet {
		sysProf := syslimit.DetectAndTune(effConc, 4)
		fmt.Printf("proxy-tester v%s | %s/%s (%d CPUs) | FD limit: %d | Ephemeral ports: %d | Concurrency: ",
			version, sysProf.OS, sysProf.Arch, sysProf.NumCPU, sysProf.RaisedNoFile, sysProf.EphemeralPortsAvail)
		if sysProf.AutoScaled {
			fmt.Printf("auto (%d -> up to %d)\n", sysProf.RecommendedInitial, sysProf.RecommendedMax)
		} else {
			fmt.Printf("fixed (%d)\n", sysProf.EffectiveConcurrency)
		}
		fmt.Printf("Calibrating judges & detecting baseline public IP...\n")
	}

	pool, err := judge.NewPool(ctx, judge.Options{
		HTTPJudges:         httpJudges,
		HTTPSJudges:        httpsJudges,
		CheckAnonymity:     !*noAnon,
		InsecureSkipVerify: *insecure,
		CalibrationTimeout: 4 * time.Second,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing judges: %v\n", err)
		return 1
	}

	if !isQuiet {
		healthyCount := 0
		for _, j := range pool.Snapshot() {
			if j.Healthy {
				healthyCount++
			}
		}
		ipDisp := pool.RealIP()
		if ipDisp == "" {
			ipDisp = "unknown"
		}
		transDisp := "filtered"
		if *allowTransparent {
			transDisp = "allowed"
		}
		fmt.Printf("Judges ready (%d/%d healthy) | Real IP: %s | Timeout: %s | Latency window: %s..%s | Transparent: %s\n",
			healthyCount, len(pool.Snapshot()), ipDisp, effTimeout, *minLatency, effMaxLat, transDisp)
	}

	probeCfg := &probe.Config{
		Timeout:            effTimeout,
		MinLatency:         *minLatency,
		MaxLatency:         effMaxLat,
		FastClose:          *fastClose,
		InsecureTargetTLS:  *insecure,
		StrictProxyTLS:     *strictProxyTLS,
		ForceRemoteDNS:     *remoteDNS,
		ProbeAllProtocols:  *probeAll,
		FirstMatchOnly:     *firstMatch,
		FilterTransparent:  !*allowTransparent,
		TargetSessionCache: tls.NewLRUClientSessionCache(4096),
	}

	isTTY := isTerminal(os.Stdout)
	var progressFn func(engine.ProgressSnapshot)
	if !isQuiet {
		progressFn = func(p engine.ProgressSnapshot) {
			line := fmt.Sprintf("[%.1fs] tested=%d/%d | live=%d | dead=%d | rate=%.1f/s | workers=%d",
				p.Elapsed.Seconds(), p.Completed, p.Queued, p.Working, p.Rejected, p.RatePerSec, p.CurrentConcurrency)
			if isTTY {
				fmt.Printf("\r\033[K%s", line)
			} else {
				fmt.Println(line)
			}
		}
	}

	res, err := engine.Run(ctx, engine.RunConfig{
		InputPath:     inputPath,
		DefaultScheme: defScheme,
		Concurrency:   effConc,
		ProbeConfig:   probeCfg,
		JudgePool:     pool,
		EnableGeoIP:   !*noGeoIP,
		OutputTXT:     txtPath,
		OutputHTML:    *outputHTML,
		OutputJSON:    *outputJSON,
		OnProgress:    progressFn,
	})
	if err != nil {
		if !isQuiet && isTTY {
			fmt.Println()
		}
		fmt.Fprintf(os.Stderr, "Run error: %v\n", err)
		return 1
	}
	if !isQuiet && isTTY {
		fmt.Println()
	}

	if err := report.WriteTXT(txtPath, res.ValidResults, *outputFmt); err != nil {
		fmt.Fprintf(os.Stderr, "Error writing TXT output %s: %v\n", txtPath, err)
		return 1
	}
	if *outputHTML != "" {
		if err := report.WriteHTML(*outputHTML, res.Summary, res.ValidResults, res.AllResults, *htmlMaxDead, *redactAuth); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing HTML report %s: %v\n", *outputHTML, err)
			return 1
		}
	}
	if *outputJSON != "" {
		if err := report.WriteJSON(*outputJSON, res.Summary, res.ValidResults, res.AllResults); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing JSON report %s: %v\n", *outputJSON, err)
			return 1
		}
	}

	if !isQuiet {
		printSummary(res.Summary)
	}
	return 0
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func printSummary(s types.ReportSummary) {
	fmt.Println("\n=== Proxy Tester Summary ===")
	fmt.Printf("Tested:      %d unique (%d input dups, %d invalid lines)\n", s.UniqueTested, s.DuplicateInputs, s.InvalidLines)
	fmt.Printf("Valid Live:  %d (%.2f%%) | Rejected: %d\n", s.ValidCount, s.SuccessRatePct, s.RejectedCount)
	fmt.Printf("Duration:    %.2fs | Throughput: %.1f proxies/s | Peak Concurrency: %d\n",
		s.DurationMs/1000.0, s.ThroughputPerSec, s.PeakConcurrency)
	if s.ValidCount > 0 {
		fmt.Printf("Latency:     min=%.1fms p50=%.1fms avg=%.1fms p95=%.1fms max=%.1fms\n",
			s.LatencyStats.MinMs, s.LatencyStats.P50Ms, s.LatencyStats.AvgMs, s.LatencyStats.P95Ms, s.LatencyStats.MaxMs)
		fmt.Printf("Protocols:   %v\n", s.ProtocolCounts)
		fmt.Printf("Anonymity:   %v\n", s.AnonymityCounts)
	}
	if len(s.FailureCounts) > 0 {
		fmt.Printf("Rejections:  %v\n", s.FailureCounts)
	}
	fmt.Printf("Output TXT:  %s (deduped, fastest -> slowest)\n", s.OutputTXT)
	if s.OutputHTML != "" {
		fmt.Printf("Report HTML: %s\n", s.OutputHTML)
	}
	if s.OutputJSON != "" {
		fmt.Printf("Report JSON: %s\n", s.OutputJSON)
	}
}
