package probe

import (
	"context"
	"net"
	"strings"
	"time"

	"proxy-tester/internal/judge"
	"proxy-tester/internal/types"
)

// Probe tests a single proxy according to its scheme (or auto-detects across HTTP/HTTPS/SOCKS4/SOCKS5)
// strictly bounded by cfg.Timeout and filtered against [cfg.MinLatency, cfg.MaxLatency].
func Probe(parentCtx context.Context, spec types.ProxySpec, pool *judge.Pool, cfg *Config) types.ProbeResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parentCtx, cfg.Timeout)
	defer cancel()

	out := types.ProbeResult{
		Spec:      spec,
		Input:     spec.RawLine,
		HostPort:  spec.FormatHostPort(spec.HasAuth),
		HasAuth:   spec.HasAuth,
		Username:  spec.Username,
		Anonymity: types.AnonUnknown,
		TestedAt:  start,
	}

	var attempts []attemptResult

	switch spec.Scheme {
	case types.ProtoSOCKS5, types.ProtoSOCKS5h:
		attempts = []attemptResult{probeSOCKS5(ctx, start, spec, nil, 0, pool, cfg)}
	case types.ProtoSOCKS4, types.ProtoSOCKS4a:
		attempts = []attemptResult{probeSOCKS4(ctx, start, spec, nil, 0, pool, cfg)}
	case types.ProtoSOCKS:
		attempts = raceProbes(ctx, start, spec, pool, cfg, []types.Protocol{
			types.ProtoSOCKS5,
			types.ProtoSOCKS4,
		})
	case types.ProtoHTTP:
		if cfg.FirstMatchOnly {
			attempts = []attemptResult{probeHTTP(ctx, start, spec, nil, 0, pool, cfg)}
		} else {
			attempts = raceProbes(ctx, start, spec, pool, cfg, []types.Protocol{
				types.ProtoHTTP,
				types.ProtoHTTPSConnect,
			})
		}
	case types.ProtoHTTPS:
		attempts = raceProbes(ctx, start, spec, pool, cfg, []types.Protocol{
			types.ProtoHTTPS,
			types.ProtoHTTPSConnect,
		})
	default: // ProtoAuto: TCP pre-filter -> concurrent protocol race
		attempts = raceProbes(ctx, start, spec, pool, cfg, []types.Protocol{
			types.ProtoHTTP,
			types.ProtoHTTPSConnect,
			types.ProtoSOCKS5,
			types.ProtoSOCKS4,
			types.ProtoHTTPS,
		})
	}

	return buildFinalResult(out, spec, attempts, start, cfg)
}

func raceProbes(ctx context.Context, start time.Time, spec types.ProxySpec, pool *judge.Pool, cfg *Config, protos []types.Protocol) []attemptResult {
	// Fast single-socket TCP reachability filter drops dead IPs/ports before spawning sibling dials.
	preConn, preTCP, dialErr := DialFast(ctx, spec.Addr)
	if dialErr != nil {
		cat, detail := ClassifyError(dialErr)
		return []attemptResult{{
			Protocol:    protos[0],
			TCPDur:      preTCP,
			TotalDur:    time.Since(start),
			Failure:     cat,
			ErrorDetail: detail,
		}}
	}

	if len(protos) == 1 {
		return []attemptResult{runSingleProto(ctx, start, protos[0], spec, preConn, preTCP, pool, cfg)}
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	resCh := make(chan attemptResult, len(protos))
	for i, p := range protos {
		var conn net.Conn
		var tcpDur time.Duration
		if i == 0 {
			conn = preConn
			tcpDur = preTCP
		}
		go func(proto types.Protocol, c net.Conn, td time.Duration) {
			resCh <- runSingleProto(raceCtx, start, proto, spec, c, td, pool, cfg)
		}(p, conn, tcpDur)
	}

	results := make([]attemptResult, 0, len(protos))
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	won := false
	authSeen := false
	httpDone := false
	connectDone := false
	socks5Done := false
	socks4Done := false

	// Check which protocols are actually in this race so we know when companion pairs finished
	hasProto := func(target types.Protocol) bool {
		for _, p := range protos {
			if p == target {
				return true
			}
		}
		return false
	}
	wantHTTP := hasProto(types.ProtoHTTP)
	wantConnect := hasProto(types.ProtoHTTPSConnect)
	wantSOCKS5 := hasProto(types.ProtoSOCKS5)
	wantSOCKS4 := hasProto(types.ProtoSOCKS4)

	armGrace := func(d time.Duration) {
		if dl, ok := raceCtx.Deadline(); ok {
			rem := time.Until(dl)
			if rem < d {
				d = rem
			}
		}
		if d <= 0 {
			raceCancel()
			return
		}
		if graceTimer == nil {
			graceTimer = time.NewTimer(d)
			graceCh = graceTimer.C
		}
	}

	for len(results) < len(protos) {
		select {
		case r := <-resCh:
			results = append(results, r)
			switch r.Protocol {
			case types.ProtoHTTP:
				httpDone = true
			case types.ProtoHTTPSConnect:
				connectDone = true
			case types.ProtoSOCKS5:
				socks5Done = true
			case types.ProtoSOCKS4:
				socks4Done = true
			}

			if r.Working {
				won = true
				isFilteredTrans := cfg.FilterTransparent && r.Anonymity == types.AnonTransparent
				if cfg.FirstMatchOnly && !isFilteredTrans {
					raceCancel()
				} else if !cfg.ProbeAllProtocols {
					// If HTTP + CONNECT pair finished (or SOCKS5 + SOCKS4 pair finished), cancel lingering probes immediately
					httpPairComplete := (!wantHTTP || httpDone) && (!wantConnect || connectDone)
					socksPairComplete := (!wantSOCKS5 || socks5Done) && (!wantSOCKS4 || socks4Done)
					if (r.Protocol == types.ProtoHTTP || r.Protocol == types.ProtoHTTPSConnect) && httpPairComplete {
						raceCancel()
					} else if (r.Protocol == types.ProtoSOCKS5 || r.Protocol == types.ProtoSOCKS4) && socksPairComplete {
						raceCancel()
					} else if r.Protocol == types.ProtoHTTPS {
						armGrace(100 * time.Millisecond)
					} else if r.Protocol == types.ProtoSOCKS5 || r.Protocol == types.ProtoSOCKS4 {
						armGrace(120 * time.Millisecond)
					} else {
						armGrace(350 * time.Millisecond)
					}
				}
			} else if !won && !authSeen && !cfg.ProbeAllProtocols && (r.Failure == types.FailAuthRequired || r.Failure == types.FailAuthFailed) {
				// Explicit auth challenge (HTTP 407 / SOCKS5 0xFF / SOCKS4 0x5D) proves protocol identity;
				// give companion probes a short grace window instead of hanging until full 3s timeout.
				authSeen = true
				armGrace(200 * time.Millisecond)
			} else if won && !cfg.ProbeAllProtocols {
				httpPairComplete := (!wantHTTP || httpDone) && (!wantConnect || connectDone)
				socksPairComplete := (!wantSOCKS5 || socks5Done) && (!wantSOCKS4 || socks4Done)
				hasHTTPWin := false
				hasSOCKSWin := false
				for _, prev := range results {
					if prev.Working {
						if prev.Protocol == types.ProtoHTTP || prev.Protocol == types.ProtoHTTPSConnect {
							hasHTTPWin = true
						}
						if prev.Protocol == types.ProtoSOCKS5 || prev.Protocol == types.ProtoSOCKS4 {
							hasSOCKSWin = true
						}
					}
				}
				if (hasHTTPWin && httpPairComplete) || (hasSOCKSWin && socksPairComplete) {
					raceCancel()
				}
			}
		case <-graceCh:
			raceCancel()
			graceCh = nil
		case <-ctx.Done():
			raceCancel()
			for len(results) < len(protos) {
				results = append(results, <-resCh)
			}
			if graceTimer != nil {
				graceTimer.Stop()
			}
			return results
		}
	}

	if graceTimer != nil {
		graceTimer.Stop()
	}
	return results
}

func runSingleProto(ctx context.Context, start time.Time, proto types.Protocol, spec types.ProxySpec, preConn net.Conn, preTCP time.Duration, pool *judge.Pool, cfg *Config) attemptResult {
	switch proto {
	case types.ProtoHTTP:
		return probeHTTP(ctx, start, spec, preConn, preTCP, pool, cfg)
	case types.ProtoHTTPSConnect:
		return probeHTTPSConnect(ctx, start, spec, preConn, preTCP, pool, cfg)
	case types.ProtoHTTPS:
		return probeHTTPSTLS(ctx, start, spec, preConn, preTCP, pool, cfg)
	case types.ProtoSOCKS5:
		return probeSOCKS5(ctx, start, spec, preConn, preTCP, pool, cfg)
	case types.ProtoSOCKS4:
		return probeSOCKS4(ctx, start, spec, preConn, preTCP, pool, cfg)
	default:
		if preConn != nil {
			CloseFast(preConn, cfg.FastClose)
		}
		return attemptResult{Protocol: proto, Failure: types.FailOther, ErrorDetail: "unknown protocol"}
	}
}

func buildFinalResult(out types.ProbeResult, spec types.ProxySpec, attempts []attemptResult, start time.Time, cfg *Config) types.ProbeResult {
	var winners []attemptResult
	for _, a := range attempts {
		if a.Working {
			winners = append(winners, a)
			switch a.Protocol {
			case types.ProtoHTTP:
				out.SupportsHTTP = true
			case types.ProtoHTTPS, types.ProtoHTTPSConnect:
				out.SupportsHTTPS = true
			case types.ProtoSOCKS4, types.ProtoSOCKS4a:
				out.SupportsSOCKS4 = true
			case types.ProtoSOCKS5, types.ProtoSOCKS5h:
				out.SupportsSOCKS5 = true
			}
		}
	}

	if len(winners) > 0 {
		// Pick primary canonical protocol in preference order:
		// If explicit scheme matched, prefer it; otherwise SOCKS5 > HTTPS(TLS) > HTTP > HTTPSConnect > SOCKS4
		best := pickBestWinner(spec, winners)
		out.Protocol = best.Protocol
		out.NormalizedURI = spec.FormatURI(best.Protocol, true)
		out.Anonymity = best.Anonymity
		out.ExitIP = best.ExitIP
		out.LeakedHeaders = best.LeakedHeaders
		out.JudgeUsed = best.JudgeUsed
		out.Latency = best.TotalDur
		out.LatencyMs = toMs(best.TotalDur)
		out.TCPMs = toMs(best.TCPDur)
		out.HandshakeMs = toMs(best.HandshakeDur)
		out.TTFBMs = toMs(best.TTFBDur)

		// Enforce strict < Timeout and [MinLatency, MaxLatency] rules
		if best.TotalDur >= cfg.Timeout {
			out.Working = false
			out.FailureReason = types.FailTimeout
			out.ErrorDetail = "exceeded hard timeout"
			return out
		}
		if cfg.MaxLatency > 0 && best.TotalDur > cfg.MaxLatency {
			out.Working = false
			out.FailureReason = types.FailTooSlow
			out.ErrorDetail = "response latency exceeded max-latency threshold"
			return out
		}
		if cfg.MinLatency > 0 && best.TotalDur < cfg.MinLatency {
			out.Working = false
			out.FailureReason = types.FailTooFast
			out.ErrorDetail = "response latency below min-latency floor"
			return out
		}
		if cfg.FilterTransparent && best.Anonymity == types.AnonTransparent {
			out.Working = false
			out.FailureReason = types.FailTransparent
			if len(best.LeakedHeaders) > 0 {
				out.ErrorDetail = "rejected transparent proxy (leaked: " + strings.Join(best.LeakedHeaders, ", ") + ")"
			} else {
				out.ErrorDetail = "rejected transparent proxy (leaks client IP)"
			}
			return out
		}

		out.Working = true
		return out
	}

	// All attempts failed: select the highest-signal diagnostic reason
	bestFail := pickBestFailure(attempts)
	out.Working = false
	out.Protocol = spec.Scheme
	if out.Protocol == "" || out.Protocol == types.ProtoAuto {
		out.Protocol = bestFail.Protocol
	}
	out.NormalizedURI = spec.FormatURI(out.Protocol, true)
	out.Latency = bestFail.TotalDur
	if out.Latency == 0 {
		out.Latency = time.Since(start)
	}
	out.LatencyMs = toMs(out.Latency)
	out.TCPMs = toMs(bestFail.TCPDur)
	out.JudgeUsed = bestFail.JudgeUsed
	out.FailureReason = bestFail.Failure
	if out.FailureReason == "" {
		out.FailureReason = types.FailOther
	}
	out.ErrorDetail = bestFail.ErrorDetail
	return out
}

func pickBestWinner(spec types.ProxySpec, winners []attemptResult) attemptResult {
	priority := func(p types.Protocol) int {
		if spec.Scheme == p || spec.Scheme.CanonicalScheme() == p.CanonicalScheme() {
			return 100
		}
		switch p {
		case types.ProtoSOCKS5, types.ProtoSOCKS5h:
			return 50
		case types.ProtoHTTPS:
			return 45
		case types.ProtoHTTP:
			return 40
		case types.ProtoHTTPSConnect:
			return 35
		case types.ProtoSOCKS4, types.ProtoSOCKS4a:
			return 30
		default:
			return 10
		}
	}

	best := winners[0]
	for _, w := range winners[1:] {
		pw, pb := priority(w.Protocol), priority(best.Protocol)
		if pw > pb || (pw == pb && w.TotalDur < best.TotalDur) {
			best = w
		}
	}
	return best
}

func pickBestFailure(attempts []attemptResult) attemptResult {
	if len(attempts) == 0 {
		return attemptResult{Failure: types.FailOther, ErrorDetail: "no probe attempts ran"}
	}
	rank := func(f types.FailureCategory) int {
		switch f {
		case types.FailLocalSocket:
			return 100
		case types.FailAuthFailed:
			return 90
		case types.FailAuthRequired:
			return 85
		case types.FailHTTPStatus:
			return 75
		case types.FailBadResponse:
			return 70
		case types.FailTLS:
			return 60
		case types.FailConnRefused:
			return 55
		case types.FailUnreachable:
			return 50
		case types.FailTimeout:
			return 40
		case types.FailProtocolMismatch:
			return 30
		case types.FailCanceled:
			return 10
		default:
			return 20
		}
	}

	best := attempts[0]
	for _, a := range attempts[1:] {
		if rank(a.Failure) > rank(best.Failure) {
			best = a
		}
	}
	return best
}

func toMs(d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(d.Microseconds()) / 1000.0
}
