package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"proxy-tester/internal/judge"
	"proxy-tester/internal/types"
)

type attemptResult struct {
	Protocol      types.Protocol
	Working       bool
	Anonymity     types.Anonymity
	ExitIP        string
	LeakedHeaders []string
	JudgeUsed     string
	TCPDur        time.Duration
	HandshakeDur  time.Duration
	TTFBDur       time.Duration
	TotalDur      time.Duration
	Failure       types.FailureCategory
	ErrorDetail   string
}

func buildHTTPProxyGETRequest(spec types.ProxySpec, target *judge.Target) []byte {
	var b bytes.Buffer
	b.Grow(256)
	b.WriteString("GET ")
	b.WriteString(target.Scheme)
	b.WriteString("://")
	b.WriteString(target.HostHeader)
	b.WriteString(target.Path)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(target.HostHeader)
	b.WriteString("\r\nUser-Agent: ")
	b.WriteString(judge.ProbeUserAgent)
	b.WriteString("\r\nAccept: */*\r\nAccept-Encoding: identity\r\nProxy-Connection: close\r\nConnection: close\r\n")
	if spec.HasAuth {
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(encodeBasicAuth(spec.Username, spec.Password))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

func buildCONNECTRequest(spec types.ProxySpec, target *judge.Target) []byte {
	dest := net.JoinHostPort(target.Host, target.Port)
	var b bytes.Buffer
	b.Grow(200)
	b.WriteString("CONNECT ")
	b.WriteString(dest)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(dest)
	b.WriteString("\r\nUser-Agent: ")
	b.WriteString(judge.ProbeUserAgent)
	b.WriteString("\r\n")
	if spec.HasAuth {
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(encodeBasicAuth(spec.Username, spec.Password))
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// probeHTTP tests plain HTTP forward proxying (GET http://judge...).
func probeHTTP(ctx context.Context, attemptStart time.Time, spec types.ProxySpec, preConn net.Conn, preTCP time.Duration, pool *judge.Pool, cfg *Config) attemptResult {
	res := attemptResult{Protocol: types.ProtoHTTP}
	target := pool.PickHTTP("")
	if target == nil {
		res.Failure = types.FailOther
		res.ErrorDetail = "no HTTP judge configured"
		return res
	}
	res.JudgeUsed = target.RawURL

	conn := preConn
	tcpDur := preTCP
	if conn == nil {
		var err error
		attemptStart = time.Now()
		conn, tcpDur, err = DialFast(ctx, spec.Addr)
		if err != nil {
			res.TCPDur = tcpDur
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
	}
	res.TCPDur = tcpDur
	stopCancel := context.AfterFunc(ctx, func() { CloseFast(conn, cfg.FastClose) })
	defer func() {
		stopCancel()
		CloseFast(conn, cfg.FastClose)
	}()

	reqBytes := buildHTTPProxyGETRequest(spec, target)
	if _, err := conn.Write(reqBytes); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	res.HandshakeDur = time.Since(attemptStart) - tcpDur

	status, _, body, ttfbAt, err := readHTTPResponse(conn)
	if err != nil {
		res.TotalDur = time.Since(attemptStart)
		cat, detail := ClassifyError(err)
		if strings.Contains(detail, "not HTTP response") {
			cat = types.FailProtocolMismatch
		}
		res.Failure = cat
		res.ErrorDetail = detail
		return res
	}
	if !ttfbAt.IsZero() {
		res.TTFBDur = ttfbAt.Sub(attemptStart)
	}
	res.TotalDur = time.Since(attemptStart)

	return evaluateJudgeOutcome(res, spec, target, pool, status, body)
}

// probeHTTPSConnect tests HTTP CONNECT tunneling to an HTTPS (or fallback HTTP) judge.
func probeHTTPSConnect(ctx context.Context, attemptStart time.Time, spec types.ProxySpec, preConn net.Conn, preTCP time.Duration, pool *judge.Pool, cfg *Config) attemptResult {
	res := attemptResult{Protocol: types.ProtoHTTPSConnect}
	target := pool.PickHTTPS("")
	if target == nil {
		res.Failure = types.FailOther
		res.ErrorDetail = "no HTTPS/CONNECT judge configured"
		return res
	}
	res.JudgeUsed = target.RawURL

	conn := preConn
	tcpDur := preTCP
	if conn == nil {
		var err error
		attemptStart = time.Now()
		conn, tcpDur, err = DialFast(ctx, spec.Addr)
		if err != nil {
			res.TCPDur = tcpDur
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
	}
	res.TCPDur = tcpDur
	stopCancel := context.AfterFunc(ctx, func() { CloseFast(conn, cfg.FastClose) })
	defer func() {
		stopCancel()
		CloseFast(conn, cfg.FastClose)
	}()

	connectReq := buildCONNECTRequest(spec, target)
	if _, err := conn.Write(connectReq); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}

	status, _, leftover, _, err := readHTTPHeaders(conn)
	if err != nil {
		res.TotalDur = time.Since(attemptStart)
		cat, detail := ClassifyError(err)
		if strings.Contains(detail, "not HTTP response") {
			cat = types.FailProtocolMismatch
		}
		res.Failure = cat
		res.ErrorDetail = detail
		return res
	}
	if status == 407 {
		res.TotalDur = time.Since(attemptStart)
		if spec.HasAuth {
			res.Failure = types.FailAuthFailed
			res.ErrorDetail = "proxy rejected credentials (HTTP 407)"
		} else {
			res.Failure = types.FailAuthRequired
			res.ErrorDetail = "proxy authentication required (HTTP 407)"
		}
		return res
	}
	if status < 200 || status >= 300 {
		res.TotalDur = time.Since(attemptStart)
		res.Failure = types.FailHTTPStatus
		res.ErrorDetail = fmt.Sprintf("CONNECT failed with HTTP %d", status)
		return res
	}

	tunnelConn := conn
	if len(leftover) > 0 {
		tunnelConn = &prefixConn{Conn: conn, prefix: leftover}
	}

	if target.Scheme == "https" {
		tlsConn := tls.Client(tunnelConn, cfg.TargetTLSConfig(target.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			if res.Failure == types.FailOther {
				res.Failure = types.FailTLS
			}
			return res
		}
		tunnelConn = tlsConn
	}
	res.HandshakeDur = time.Since(attemptStart) - tcpDur

	if _, err := tunnelConn.Write(target.RawGETBytes); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}

	jStatus, _, body, ttfbAt, err := readHTTPResponse(tunnelConn)
	if err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	if !ttfbAt.IsZero() {
		res.TTFBDur = ttfbAt.Sub(attemptStart)
	}
	res.TotalDur = time.Since(attemptStart)

	return evaluateJudgeOutcome(res, spec, target, pool, jStatus, body)
}

// probeHTTPSTLS tests a TLS-encrypted HTTP proxy (client speaks TLS directly to the proxy port).
func probeHTTPSTLS(ctx context.Context, attemptStart time.Time, spec types.ProxySpec, preConn net.Conn, preTCP time.Duration, pool *judge.Pool, cfg *Config) attemptResult {
	res := attemptResult{Protocol: types.ProtoHTTPS}
	target := pool.PickHTTP("")
	if target == nil {
		target = pool.PickHTTPS("")
	}
	if target == nil {
		res.Failure = types.FailOther
		res.ErrorDetail = "no judge configured"
		return res
	}
	res.JudgeUsed = target.RawURL

	conn := preConn
	tcpDur := preTCP
	if conn == nil {
		var err error
		attemptStart = time.Now()
		conn, tcpDur, err = DialFast(ctx, spec.Addr)
		if err != nil {
			res.TCPDur = tcpDur
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
	}
	res.TCPDur = tcpDur
	stopCancel := context.AfterFunc(ctx, func() { CloseFast(conn, cfg.FastClose) })
	defer func() {
		stopCancel()
		CloseFast(conn, cfg.FastClose)
	}()

	tlsConn := tls.Client(conn, cfg.ProxyTLSConfig(spec.Host))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.TotalDur = time.Since(attemptStart)
		cat, detail := ClassifyError(err)
		if cat == types.FailOther {
			cat = types.FailTLS
		}
		res.Failure = cat
		res.ErrorDetail = detail
		return res
	}
	res.HandshakeDur = time.Since(attemptStart) - tcpDur

	// If target is HTTPS, run CONNECT over the TLS proxy connection; if HTTP, send proxy GET.
	if target.Scheme == "https" {
		if _, err := tlsConn.Write(buildCONNECTRequest(spec, target)); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		cStatus, _, leftover, _, err := readHTTPHeaders(tlsConn)
		if err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		if cStatus == 407 {
			res.TotalDur = time.Since(attemptStart)
			if spec.HasAuth {
				res.Failure = types.FailAuthFailed
			} else {
				res.Failure = types.FailAuthRequired
			}
			res.ErrorDetail = "proxy HTTP 407"
			return res
		}
		if cStatus < 200 || cStatus >= 300 {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailHTTPStatus
			res.ErrorDetail = fmt.Sprintf("CONNECT over TLS proxy failed: HTTP %d", cStatus)
			return res
		}
		innerConn := net.Conn(tlsConn)
		if len(leftover) > 0 {
			innerConn = &prefixConn{Conn: tlsConn, prefix: leftover}
		}
		innerTLS := tls.Client(innerConn, cfg.TargetTLSConfig(target.Host))
		if err := innerTLS.HandshakeContext(ctx); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailTLS
			res.ErrorDetail = err.Error()
			return res
		}
		if _, err := innerTLS.Write(target.RawGETBytes); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		jStatus, _, body, ttfbAt, err := readHTTPResponse(innerTLS)
		if err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		if !ttfbAt.IsZero() {
			res.TTFBDur = ttfbAt.Sub(attemptStart)
		}
		res.TotalDur = time.Since(attemptStart)
		return evaluateJudgeOutcome(res, spec, target, pool, jStatus, body)
	}

	reqBytes := buildHTTPProxyGETRequest(spec, target)
	if _, err := tlsConn.Write(reqBytes); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	status, _, body, ttfbAt, err := readHTTPResponse(tlsConn)
	if err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	if !ttfbAt.IsZero() {
		res.TTFBDur = ttfbAt.Sub(attemptStart)
	}
	res.TotalDur = time.Since(attemptStart)
	return evaluateJudgeOutcome(res, spec, target, pool, status, body)
}

func evaluateJudgeOutcome(res attemptResult, spec types.ProxySpec, target *judge.Target, pool *judge.Pool, status int, body []byte) attemptResult {
	if status == 407 {
		if spec.HasAuth {
			res.Failure = types.FailAuthFailed
			res.ErrorDetail = "proxy rejected credentials (HTTP 407)"
		} else {
			res.Failure = types.FailAuthRequired
			res.ErrorDetail = "proxy authentication required (HTTP 407)"
		}
		return res
	}

	parsed, ok := judge.ParseResponse(target, status, body)
	if !ok {
		if status == 429 || status == 502 || status == 503 || status == 504 {
			pool.ReportFailure(target)
			res.Failure = types.FailHTTPStatus
			res.ErrorDetail = fmt.Sprintf("judge/upstream HTTP %d", status)
		} else if status < 200 || status >= 300 {
			res.Failure = types.FailHTTPStatus
			res.ErrorDetail = fmt.Sprintf("HTTP %d", status)
		} else {
			res.Failure = types.FailBadResponse
			res.ErrorDetail = "unexpected response payload (possible captive portal or MITM)"
		}
		return res
	}

	pool.ReportSuccess(target)
	anon, leaked := pool.EvaluateAnonymity(target, parsed)
	res.Working = true
	res.ExitIP = parsed.ExitIP
	res.Anonymity = anon
	res.LeakedHeaders = leaked
	return res
}
