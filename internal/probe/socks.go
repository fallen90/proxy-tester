package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"proxy-tester/internal/judge"
	"proxy-tester/internal/types"
)

// probeSOCKS5 executes a zero-bloat wire-level RFC 1928 / RFC 1929 SOCKS5 probe.
func probeSOCKS5(ctx context.Context, attemptStart time.Time, spec types.ProxySpec, preConn net.Conn, preTCP time.Duration, pool *judge.Pool, cfg *Config) attemptResult {
	res := attemptResult{Protocol: types.ProtoSOCKS5}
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

	portNum, err := strconv.Atoi(target.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		res.Failure = types.FailOther
		res.ErrorDetail = "invalid target port"
		return res
	}

	conn := preConn
	tcpDur := preTCP
	if conn == nil {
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

	// Step 1: Greeting (offer username/password + no-auth when creds provided, or no-auth only)
	if spec.HasAuth {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x02, 0x00}); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
	}

	var methodReply [2]byte
	if _, err := io.ReadFull(conn, methodReply[:]); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	if methodReply[0] != 0x05 {
		res.TotalDur = time.Since(attemptStart)
		res.Failure = types.FailProtocolMismatch
		res.ErrorDetail = fmt.Sprintf("non-SOCKS5 version byte 0x%02x", methodReply[0])
		return res
	}

	switch methodReply[1] {
	case 0x00:
		// No authentication required
	case 0x02:
		if !spec.HasAuth {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailAuthRequired
			res.ErrorDetail = "SOCKS5 requires username/password auth (method 0x02)"
			return res
		}
		if len(spec.Username) > 255 || len(spec.Password) > 255 {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailAuthFailed
			res.ErrorDetail = "SOCKS5 username/password exceeds 255 bytes"
			return res
		}
		authBuf := make([]byte, 0, 3+len(spec.Username)+len(spec.Password))
		authBuf = append(authBuf, 0x01, byte(len(spec.Username)))
		authBuf = append(authBuf, spec.Username...)
		authBuf = append(authBuf, byte(len(spec.Password)))
		authBuf = append(authBuf, spec.Password...)
		if _, err := conn.Write(authBuf); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		if authReply[1] != 0x00 {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailAuthFailed
			res.ErrorDetail = fmt.Sprintf("SOCKS5 RFC1929 auth failed (status 0x%02x)", authReply[1])
			return res
		}
	case 0xFF:
		res.TotalDur = time.Since(attemptStart)
		if spec.HasAuth {
			res.Failure = types.FailAuthFailed
			res.ErrorDetail = "SOCKS5 rejected all offered auth methods (0xFF)"
		} else {
			res.Failure = types.FailAuthRequired
			res.ErrorDetail = "SOCKS5 requires authentication (0xFF)"
		}
		return res
	default:
		res.TotalDur = time.Since(attemptStart)
		res.Failure = types.FailAuthRequired
		res.ErrorDetail = fmt.Sprintf("unsupported SOCKS5 auth method 0x%02x", methodReply[1])
		return res
	}

	// Step 2: CONNECT request (prefer pre-resolved IPv4 ATYP=0x01 to skip remote DNS RTT)
	reqBuf := make([]byte, 0, 264)
	reqBuf = append(reqBuf, 0x05, 0x01, 0x00)
	if target.ResolvedIPv4 != nil && !cfg.ForceRemoteDNS && spec.Scheme != types.ProtoSOCKS5h {
		reqBuf = append(reqBuf, 0x01)
		reqBuf = append(reqBuf, target.ResolvedIPv4.To4()...)
	} else if ip := net.ParseIP(target.Host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			reqBuf = append(reqBuf, 0x01)
			reqBuf = append(reqBuf, ip4...)
		} else {
			reqBuf = append(reqBuf, 0x04)
			reqBuf = append(reqBuf, ip.To16()...)
		}
	} else {
		if len(target.Host) > 255 {
			res.Failure = types.FailOther
			res.ErrorDetail = "judge hostname > 255 bytes"
			return res
		}
		reqBuf = append(reqBuf, 0x03, byte(len(target.Host)))
		reqBuf = append(reqBuf, target.Host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	reqBuf = append(reqBuf, portBytes[:]...)

	if _, err := conn.Write(reqBuf); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	if repHdr[0] != 0x05 {
		res.TotalDur = time.Since(attemptStart)
		res.Failure = types.FailProtocolMismatch
		res.ErrorDetail = fmt.Sprintf("invalid SOCKS5 connect reply version 0x%02x", repHdr[0])
		return res
	}

	// Drain bound address bytes cleanly before inspecting reply status or sending HTTP
	var drainLen int
	switch repHdr[3] {
	case 0x01:
		drainLen = 4 + 2
	case 0x04:
		drainLen = 16 + 2
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
		drainLen = int(dLen[0]) + 2
	default:
		res.TotalDur = time.Since(attemptStart)
		res.Failure = types.FailProtocolMismatch
		res.ErrorDetail = fmt.Sprintf("unknown SOCKS5 ATYP 0x%02x", repHdr[3])
		return res
	}
	if drainLen > 0 {
		var discard [260]byte
		if _, err := io.ReadFull(conn, discard[:drainLen]); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure, res.ErrorDetail = ClassifyError(err)
			return res
		}
	}

	if repHdr[1] != 0x00 {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = mapSOCKS5ReplyError(repHdr[1])
		return res
	}

	// Step 3: Tunnel established -> send judge GET request (with TLS if HTTPS target)
	streamConn := conn
	if target.Scheme == "https" {
		tlsConn := tls.Client(conn, cfg.TargetTLSConfig(target.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailTLS
			res.ErrorDetail = err.Error()
			return res
		}
		streamConn = tlsConn
	}
	res.HandshakeDur = time.Since(attemptStart) - tcpDur

	if _, err := streamConn.Write(target.RawGETBytes); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}

	status, _, body, ttfbAt, err := readHTTPResponse(streamConn)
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

func mapSOCKS5ReplyError(rep byte) (types.FailureCategory, string) {
	switch rep {
	case 0x02:
		return types.FailHTTPStatus, "SOCKS5 connection not allowed by ruleset (0x02)"
	case 0x03:
		return types.FailUnreachable, "SOCKS5 network unreachable (0x03)"
	case 0x04:
		return types.FailUnreachable, "SOCKS5 host unreachable (0x04)"
	case 0x05:
		return types.FailConnRefused, "SOCKS5 target connection refused (0x05)"
	case 0x06:
		return types.FailTimeout, "SOCKS5 TTL expired (0x06)"
	default:
		return types.FailOther, fmt.Sprintf("SOCKS5 connect error 0x%02x", rep)
	}
}

// probeSOCKS4 executes a wire-level SOCKS4 / SOCKS4a probe.
func probeSOCKS4(ctx context.Context, attemptStart time.Time, spec types.ProxySpec, preConn net.Conn, preTCP time.Duration, pool *judge.Pool, cfg *Config) attemptResult {
	res := attemptResult{Protocol: types.ProtoSOCKS4}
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

	portNum, err := strconv.Atoi(target.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		res.Failure = types.FailOther
		res.ErrorDetail = "invalid target port"
		return res
	}

	conn := preConn
	tcpDur := preTCP
	if conn == nil {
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

	use4a := spec.Scheme == types.ProtoSOCKS4a || cfg.ForceRemoteDNS || target.ResolvedIPv4 == nil
	reqBuf := make([]byte, 0, 16+len(spec.Username)+len(target.Host))
	reqBuf = append(reqBuf, 0x04, 0x01, byte(portNum>>8), byte(portNum))
	if use4a {
		reqBuf = append(reqBuf, 0x00, 0x00, 0x00, 0x01)
	} else {
		reqBuf = append(reqBuf, target.ResolvedIPv4.To4()...)
	}
	if spec.HasAuth && spec.Username != "" {
		reqBuf = append(reqBuf, spec.Username...)
	}
	reqBuf = append(reqBuf, 0x00)
	if use4a {
		reqBuf = append(reqBuf, target.Host...)
		reqBuf = append(reqBuf, 0x00)
	}

	if _, err := conn.Write(reqBuf); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}

	var reply [8]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}
	if reply[0] != 0x00 {
		res.TotalDur = time.Since(attemptStart)
		res.Failure = types.FailProtocolMismatch
		res.ErrorDetail = fmt.Sprintf("non-SOCKS4 reply version byte 0x%02x", reply[0])
		return res
	}
	if reply[1] != 0x5A {
		res.TotalDur = time.Since(attemptStart)
		switch reply[1] {
		case 0x5B:
			res.Failure = types.FailConnRefused
			res.ErrorDetail = "SOCKS4 request rejected or failed (0x5B)"
		case 0x5C:
			res.Failure = types.FailAuthRequired
			res.ErrorDetail = "SOCKS4 identd unreachable (0x5C)"
		case 0x5D:
			res.Failure = types.FailAuthFailed
			res.ErrorDetail = "SOCKS4 userid rejected (0x5D)"
		default:
			res.Failure = types.FailOther
			res.ErrorDetail = fmt.Sprintf("SOCKS4 error 0x%02x", reply[1])
		}
		return res
	}

	streamConn := conn
	if target.Scheme == "https" {
		tlsConn := tls.Client(conn, cfg.TargetTLSConfig(target.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			res.TotalDur = time.Since(attemptStart)
			res.Failure = types.FailTLS
			res.ErrorDetail = err.Error()
			return res
		}
		streamConn = tlsConn
	}
	res.HandshakeDur = time.Since(attemptStart) - tcpDur

	if _, err := streamConn.Write(target.RawGETBytes); err != nil {
		res.TotalDur = time.Since(attemptStart)
		res.Failure, res.ErrorDetail = ClassifyError(err)
		return res
	}

	status, _, body, ttfbAt, err := readHTTPResponse(streamConn)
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
