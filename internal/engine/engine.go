package engine

import (
	"context"
	"io"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"proxy-tester/internal/geoip"
	"proxy-tester/internal/judge"
	"proxy-tester/internal/parser"
	"proxy-tester/internal/probe"
	"proxy-tester/internal/syslimit"
	"proxy-tester/internal/types"
)

// ProgressSnapshot captures live testing telemetry for CLI display.
type ProgressSnapshot struct {
	Elapsed            time.Duration
	Queued             int64
	Completed          int64
	Working            int64
	Rejected           int64
	CurrentConcurrency int
	MaxConcurrency     int
	RatePerSec         float64
	ReadingDone        bool
}

// RunConfig defines execution parameters for a test run.
type RunConfig struct {
	InputPath     string
	InputReader   io.Reader // optional override for testing
	DefaultScheme types.Protocol
	Concurrency   int // <=0 enables system auto-scaling
	ProbeConfig   *probe.Config
	JudgePool     *judge.Pool
	EnableGeoIP   bool
	OutputTXT     string
	OutputHTML    string
	OutputJSON    string
	OnProgress    func(ProgressSnapshot)
}

// RunResult holds full run outputs and summary analytics.
type RunResult struct {
	Summary      types.ReportSummary
	ValidResults []types.ProbeResult
	AllResults   []types.ProbeResult
}

// Run executes streaming parsing, adaptive parallel probing, deduplication, speed sorting, and analytics.
func Run(ctx context.Context, cfg RunConfig) (*RunResult, error) {
	startedAt := time.Now()

	fdPerProxy := 4
	if cfg.DefaultScheme != "" && cfg.DefaultScheme != types.ProtoAuto {
		if cfg.DefaultScheme == types.ProtoSOCKS4 || cfg.DefaultScheme == types.ProtoSOCKS5 ||
			cfg.DefaultScheme == types.ProtoSOCKS4a || cfg.DefaultScheme == types.ProtoSOCKS5h {
			fdPerProxy = 1
		} else {
			fdPerProxy = 2
		}
	}

	sysProfile := syslimit.DetectAndTune(cfg.Concurrency, fdPerProxy)
	maxLimit := sysProfile.EffectiveConcurrency
	if sysProfile.AutoScaled {
		maxLimit = sysProfile.RecommendedMax
	}
	ctrl := syslimit.NewAdaptiveController(sysProfile.EffectiveConcurrency, 32, maxLimit, sysProfile.AutoScaled)

	workCh := make(chan types.ProxySpec, 4096)

	var streamStats parser.StreamStats
	var streamErr error
	var readingDone atomic.Bool

	readDoneCh := make(chan struct{})
	go func() {
		defer close(workCh)
		defer close(readDoneCh)
		if cfg.InputReader != nil {
			streamStats, streamErr = parser.StreamReader(ctx, cfg.InputReader, cfg.DefaultScheme, workCh)
		} else {
			streamStats, streamErr = parser.StreamFile(ctx, cfg.InputPath, cfg.DefaultScheme, workCh)
		}
		readingDone.Store(true)
	}()

	var completedCount atomic.Int64
	var workingCount atomic.Int64
	var rejectedCount atomic.Int64
	var queuedCount atomic.Int64

	var resultsMu sync.Mutex
	allResults := make([]types.ProbeResult, 0, 1024)

	// AIMD scaler + progress ticker
	tickerStop := make(chan struct{})
	tickerDone := make(chan struct{})
	go func() {
		defer close(tickerDone)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				lim, _ := ctrl.Step()
				if cfg.OnProgress != nil {
					done := completedCount.Load()
					okC := workingCount.Load()
					elapsed := time.Since(startedAt)
					rate := 0.0
					if elapsed.Seconds() > 0 {
						rate = float64(done) / elapsed.Seconds()
					}
					cfg.OnProgress(ProgressSnapshot{
						Elapsed:            elapsed,
						Queued:             queuedCount.Load(),
						Completed:          done,
						Working:            okC,
						Rejected:           rejectedCount.Load(),
						CurrentConcurrency: lim,
						MaxConcurrency:     maxLimit,
						RatePerSec:         rate,
						ReadingDone:        readingDone.Load(),
					})
				}
			case <-ctx.Done():
				return
			case <-tickerStop:
				return
			}
		}
	}()

	// Dispatch loop gated strictly by AdaptiveController permits
	var workersWG sync.WaitGroup
dispatchLoop:
	for {
		select {
		case spec, ok := <-workCh:
			if !ok {
				break dispatchLoop
			}
			queuedCount.Add(1)
			if !ctrl.Acquire(ctx) {
				break dispatchLoop
			}
			workersWG.Add(1)
			go func(s types.ProxySpec) {
				defer workersWG.Done()
				defer ctrl.Release()

				res := probe.Probe(ctx, s, cfg.JudgePool, cfg.ProbeConfig)
				localPressure := res.FailureReason == types.FailLocalSocket
				ctrl.RecordCompletion(localPressure)

				completedCount.Add(1)
				if res.Working {
					workingCount.Add(1)
				} else {
					rejectedCount.Add(1)
				}

				resultsMu.Lock()
				allResults = append(allResults, res)
				resultsMu.Unlock()
			}(spec)
		case <-ctx.Done():
			break dispatchLoop
		}
	}

	workersWG.Wait()
	<-readDoneCh

	close(tickerStop)
	<-tickerDone

	if streamErr != nil && ctx.Err() == nil {
		return nil, streamErr
	}

	// Optional batched exit-IP GeoIP enrichment on working proxies
	if cfg.EnableGeoIP && ctx.Err() == nil {
		geoip.EnrichResults(ctx, allResults)
	}

	finishedAt := time.Now()
	duration := finishedAt.Sub(startedAt)

	// Deduplicate working proxies and sort fastest -> slowest
	validMap := make(map[string]types.ProbeResult, len(allResults)/4+16)
	var dupOutputs int64
	for _, r := range allResults {
		if !r.Working {
			continue
		}
		k := r.OutputKey()
		if existing, exists := validMap[k]; exists {
			dupOutputs++
			if r.Latency < existing.Latency {
				validMap[k] = r
			}
			continue
		}
		validMap[k] = r
	}

	validResults := make([]types.ProbeResult, 0, len(validMap))
	for _, r := range validMap {
		validResults = append(validResults, r)
	}
	sort.Slice(validResults, func(i, j int) bool {
		if validResults[i].Latency != validResults[j].Latency {
			return validResults[i].Latency < validResults[j].Latency
		}
		if validResults[i].TCPMs != validResults[j].TCPMs {
			return validResults[i].TCPMs < validResults[j].TCPMs
		}
		return validResults[i].NormalizedURI < validResults[j].NormalizedURI
	})

	// Sort allResults: valid fastest-first, then rejected by input order/latency
	sort.Slice(allResults, func(i, j int) bool {
		if allResults[i].Working != allResults[j].Working {
			return allResults[i].Working
		}
		if allResults[i].Working {
			return allResults[i].Latency < allResults[j].Latency
		}
		return allResults[i].Spec.LineNum < allResults[j].Spec.LineNum
	})

	summary := buildSummary(
		startedAt, finishedAt, duration,
		cfg, sysProfile, ctrl.PeakConcurrency(),
		streamStats, int64(len(allResults)), int64(len(validResults)), dupOutputs,
		validResults, allResults,
	)

	if cfg.OnProgress != nil {
		rate := 0.0
		if duration.Seconds() > 0 {
			rate = float64(len(allResults)) / duration.Seconds()
		}
		cfg.OnProgress(ProgressSnapshot{
			Elapsed:            duration,
			Queued:             streamStats.UniqueQueued,
			Completed:          int64(len(allResults)),
			Working:            int64(len(validResults)),
			Rejected:           int64(len(allResults)) - int64(len(validResults)),
			CurrentConcurrency: ctrl.CurrentLimit(),
			MaxConcurrency:     maxLimit,
			RatePerSec:         rate,
			ReadingDone:        true,
		})
	}

	return &RunResult{
		Summary:      summary,
		ValidResults: validResults,
		AllResults:   allResults,
	}, nil
}

func buildSummary(
	startedAt, finishedAt time.Time,
	duration time.Duration,
	cfg RunConfig,
	sysProfile types.SystemProfile,
	peakConc int,
	streamStats parser.StreamStats,
	uniqueTested, validCount, dupOutputs int64,
	validResults, allResults []types.ProbeResult,
) types.ReportSummary {
	protoCounts := make(map[string]int64)
	anonCounts := make(map[string]int64)
	failCounts := make(map[string]int64)
	countryCounts := make(map[string]int64)

	buckets := []types.HistogramBucket{
		{Label: "0-100ms"},
		{Label: "100-250ms"},
		{Label: "250-500ms"},
		{Label: "500-1000ms"},
		{Label: "1000-2000ms"},
		{Label: "2000-3000ms"},
		{Label: "3000ms+"},
	}

	latencies := make([]float64, 0, len(validResults))
	var sumLat float64

	for _, r := range validResults {
		protoCounts[string(r.Protocol)]++
		anonCounts[string(r.Anonymity)]++
		if r.Geo != nil && r.Geo.CountryCode != "" {
			countryCounts[r.Geo.CountryCode]++
		}
		latencies = append(latencies, r.LatencyMs)
		sumLat += r.LatencyMs

		switch {
		case r.LatencyMs < 100:
			buckets[0].Count++
		case r.LatencyMs < 250:
			buckets[1].Count++
		case r.LatencyMs < 500:
			buckets[2].Count++
		case r.LatencyMs < 1000:
			buckets[3].Count++
		case r.LatencyMs < 2000:
			buckets[4].Count++
		case r.LatencyMs < 3000:
			buckets[5].Count++
		default:
			buckets[6].Count++
		}
	}

	for _, r := range allResults {
		if !r.Working {
			reason := string(r.FailureReason)
			if reason == "" {
				reason = string(types.FailOther)
			}
			failCounts[reason]++
		}
	}

	var latStats types.LatencyStats
	if len(latencies) > 0 {
		sort.Float64s(latencies)
		latStats = types.LatencyStats{
			MinMs: round2(latencies[0]),
			P50Ms: round2(percentile(latencies, 0.50)),
			AvgMs: round2(sumLat / float64(len(latencies))),
			P90Ms: round2(percentile(latencies, 0.90)),
			P95Ms: round2(percentile(latencies, 0.95)),
			P99Ms: round2(percentile(latencies, 0.99)),
			MaxMs: round2(latencies[len(latencies)-1]),
		}
	}

	var fastest *types.ProbeResult
	if len(validResults) > 0 {
		cp := validResults[0]
		fastest = &cp
	}

	rejected := uniqueTested - validCount
	successRate := 0.0
	if uniqueTested > 0 {
		successRate = round2(float64(validCount) * 100.0 / float64(uniqueTested))
	}
	throughput := 0.0
	if duration.Seconds() > 0 {
		throughput = round2(float64(uniqueTested) / duration.Seconds())
	}

	return types.ReportSummary{
		StartedAt:        startedAt,
		FinishedAt:       finishedAt,
		DurationMs:       round2(float64(duration.Microseconds()) / 1000.0),
		InputFile:        cfg.InputPath,
		OutputTXT:        cfg.OutputTXT,
		OutputHTML:       cfg.OutputHTML,
		OutputJSON:       cfg.OutputJSON,
		TotalLinesRead:   streamStats.TotalLines,
		InvalidLines:     streamStats.InvalidLines,
		DuplicateInputs:  streamStats.DuplicateLines,
		UniqueTested:     uniqueTested,
		ValidCount:       validCount,
		RejectedCount:    rejected,
		DuplicateOutputs: dupOutputs,
		SuccessRatePct:   successRate,
		ThroughputPerSec: throughput,
		TimeoutMs:        cfg.ProbeConfig.Timeout.Milliseconds(),
		MinLatencyMs:     cfg.ProbeConfig.MinLatency.Milliseconds(),
		MaxLatencyMs:     cfg.ProbeConfig.MaxLatency.Milliseconds(),
		PeakConcurrency:  peakConc,
		RealPublicIP:     cfg.JudgePool.RealIP(),
		System:           sysProfile,
		Judges:           cfg.JudgePool.Snapshot(),
		ProtocolCounts:   protoCounts,
		AnonymityCounts:  anonCounts,
		FailureCounts:    failCounts,
		CountryCounts:    countryCounts,
		LatencyHistogram: buckets,
		LatencyStats:     latStats,
		FastestProxy:     fastest,
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	idx := p * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return sorted[lo]
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1-frac) + sorted[hi]*frac
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
