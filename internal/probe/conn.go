package probe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"proxy-tester/internal/types"
)

const (
	maxHTTPHeaderBytes = 32 * 1024
	maxHTTPBodyBytes   = 64 * 1024
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 8192)
		return &b
	},
}

func getBuf() *[]byte {
	return bufPool.Get().(*[]byte)
}

func putBuf(b *[]byte) {
	if b != nil && cap(*b) >= 8192 {
		bufPool.Put(b)
	}
}

// Config governs probe timeouts, socket options, TLS, and detection behavior.
type Config struct {
	Timeout            time.Duration
	MinLatency         time.Duration
	MaxLatency         time.Duration
	FastClose          bool
	InsecureTargetTLS  bool
	StrictProxyTLS     bool
	ForceRemoteDNS     bool
	ProbeAllProtocols  bool // Wait full budget for multi-protocol on same port vs smart grace cancel
	FirstMatchOnly     bool // Cancel sibling probes immediately on first working protocol
	FilterTransparent  bool // Reject transparent proxies that leak the real client IP (enabled by default in CLI)
	TargetSessionCache tls.ClientSessionCache
}

// TargetTLSConfig builds a lightweight TLS config with shared session resumption cache.
func (c *Config) TargetTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: c.InsecureTargetTLS,
		NextProtos:         []string{"http/1.1"},
		ClientSessionCache: c.TargetSessionCache,
		MinVersion:         tls.VersionTLS12,
	}
}

// ProxyTLSConfig builds TLS config for connecting to an HTTPS (TLS-wrapped) proxy itself.
func (c *Config) ProxyTLSConfig(proxyHost string) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: !c.StrictProxyTLS,
		NextProtos:         []string{"http/1.1"},
		MinVersion:         tls.VersionTLS12,
	}
	if net.ParseIP(proxyHost) == nil {
		cfg.ServerName = proxyHost
	}
	return cfg
}

// DialFast establishes a TCP connection with TCP_NODELAY and strict deadline.
func DialFast(ctx context.Context, addr string) (net.Conn, time.Duration, error) {
	d := net.Dialer{
		KeepAlive: -1,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				setTCPNoDelay(fd)
			})
		},
	}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	return conn, elapsed, nil
}

// CloseFast closes a connection, using SO_LINGER=0 when fastClose is true to avoid TIME_WAIT port exhaustion.
func CloseFast(conn net.Conn, fastClose bool) {
	if conn == nil {
		return
	}
	if fastClose {
		if tcp := unwrapTCPConn(conn); tcp != nil {
			_ = tcp.SetLinger(0)
		}
	}
	_ = conn.Close()
}

func unwrapTCPConn(conn net.Conn) *net.TCPConn {
	for conn != nil {
		switch c := conn.(type) {
		case *net.TCPConn:
			return c
		case *tls.Conn:
			conn = c.NetConn()
		case *prefixConn:
			conn = c.Conn
		default:
			return nil
		}
	}
	return nil
}

// prefixConn prepends already-read bytes back ahead of net.Conn reads.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func encodeBasicAuth(user, pass string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
}

// IsLocalSocketPressure reports whether err indicates OS FD / ephemeral port / mbuf exhaustion.
func IsLocalSocketPressure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "too many open files") ||
		strings.Contains(msg, "can't assign requested address") ||
		strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "no buffer space available")
}

// ClassifyError converts a network/protocol error into a structured FailureCategory.
func ClassifyError(err error) (types.FailureCategory, string) {
	if err == nil {
		return types.FailNone, ""
	}
	if IsLocalSocketPressure(err) {
		return types.FailLocalSocket, err.Error()
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return types.FailTimeout, "timed out"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return types.FailTimeout, "timed out"
	}
	if errors.Is(err, context.Canceled) {
		return types.FailCanceled, "canceled"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return types.FailConnRefused, "connection refused"
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return types.FailUnreachable, err.Error()
	}

	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "i/o timeout") || strings.Contains(low, "deadline exceeded"):
		return types.FailTimeout, msg
	case strings.Contains(low, "connection refused"):
		return types.FailConnRefused, msg
	case strings.Contains(low, "tls:") || strings.Contains(low, "x509:") || strings.Contains(low, "handshake"):
		return types.FailTLS, msg
	default:
		return types.FailOther, msg
	}
}

// readHTTPHeaders reads up to \r\n\r\n and returns status code, lowercased headers,
// any already-buffered body bytes, and TTFB timestamp.
func readHTTPHeaders(conn net.Conn) (status int, headers map[string]string, leftover []byte, ttfb time.Time, err error) {
	bp := getBuf()
	defer putBuf(bp)
	tmp := *bp

	acc := make([]byte, 0, 2048)
	var headerEnd int = -1

	for {
		n, rerr := conn.Read(tmp)
		if n > 0 {
			if ttfb.IsZero() {
				ttfb = time.Now()
			}
			acc = append(acc, tmp[:n]...)
			if idx := bytes.Index(acc, []byte("\r\n\r\n")); idx != -1 {
				headerEnd = idx + 4
				break
			}
			if idx := bytes.Index(acc, []byte("\n\n")); idx != -1 {
				headerEnd = idx + 2
				break
			}
			if len(acc) > maxHTTPHeaderBytes {
				return 0, nil, nil, ttfb, fmt.Errorf("http response headers exceeded %d bytes", maxHTTPHeaderBytes)
			}
		}
		if rerr != nil {
			if rerr == io.EOF && len(acc) > 0 {
				if idx := bytes.Index(acc, []byte("\r\n\r\n")); idx != -1 {
					headerEnd = idx + 4
					break
				}
			}
			return 0, nil, nil, ttfb, rerr
		}
	}

	rawHeader := acc[:headerEnd]
	if len(acc) > headerEnd {
		leftover = append([]byte(nil), acc[headerEnd:]...)
	}

	status, headers, err = parseHeaderBlock(rawHeader)
	return status, headers, leftover, ttfb, err
}

func parseHeaderBlock(raw []byte) (int, map[string]string, error) {
	s := string(raw)
	lines := strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return 0, nil, errors.New("empty http response")
	}
	statusLine := strings.TrimSpace(lines[0])
	if !strings.HasPrefix(statusLine, "HTTP/") {
		return 0, nil, fmt.Errorf("not HTTP response: %q", truncate(statusLine, 48))
	}
	sp1 := strings.IndexByte(statusLine, ' ')
	if sp1 == -1 || len(statusLine) < sp1+4 {
		return 0, nil, fmt.Errorf("malformed status line: %q", truncate(statusLine, 48))
	}
	rest := strings.TrimSpace(statusLine[sp1+1:])
	codeStr := rest
	if sp2 := strings.IndexByte(rest, ' '); sp2 != -1 {
		codeStr = rest[:sp2]
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil {
		return 0, nil, fmt.Errorf("invalid status code %q", codeStr)
	}

	hdrs := make(map[string]string, len(lines))
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if prev, exists := hdrs[key]; exists {
			hdrs[key] = prev + ", " + val
		} else {
			hdrs[key] = val
		}
	}
	return code, hdrs, nil
}

// readHTTPResponse reads a full HTTP/1.x response quickly without waiting for FIN when length/chunking is known.
func readHTTPResponse(conn net.Conn) (status int, headers map[string]string, body []byte, ttfb time.Time, err error) {
	status, headers, leftover, ttfb, err := readHTTPHeaders(conn)
	if err != nil {
		return status, headers, nil, ttfb, err
	}

	if status == 204 || status == 304 || (status >= 100 && status < 200) {
		return status, headers, nil, ttfb, nil
	}

	te := strings.ToLower(headers["transfer-encoding"])
	if strings.Contains(te, "chunked") {
		rawBody, cerr := readChunkedBody(conn, leftover)
		if cerr != nil {
			return status, headers, nil, ttfb, cerr
		}
		return status, headers, maybeGunzip(headers, rawBody), ttfb, nil
	}

	if clStr, ok := headers["content-length"]; ok {
		cl, convErr := strconv.Atoi(strings.TrimSpace(clStr))
		if convErr == nil && cl >= 0 {
			if cl > maxHTTPBodyBytes {
				cl = maxHTTPBodyBytes
			}
			if cl == 0 {
				return status, headers, nil, ttfb, nil
			}
			out := make([]byte, cl)
			copied := copy(out, leftover)
			if copied < cl {
				_, rerr := io.ReadFull(conn, out[copied:])
				if rerr != nil {
					return status, headers, nil, ttfb, rerr
				}
			}
			return status, headers, maybeGunzip(headers, out), ttfb, nil
		}
	}

	// Fallback: EOF-delimited body (HTTP/1.0)
	out := make([]byte, 0, len(leftover)+1024)
	out = append(out, leftover...)
	bp := getBuf()
	defer putBuf(bp)
	tmp := *bp
	for len(out) < maxHTTPBodyBytes {
		n, rerr := conn.Read(tmp)
		if n > 0 {
			rem := maxHTTPBodyBytes - len(out)
			if n > rem {
				n = rem
			}
			out = append(out, tmp[:n]...)
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			if len(out) > 0 {
				break
			}
			return status, headers, nil, ttfb, rerr
		}
	}
	return status, headers, maybeGunzip(headers, out), ttfb, nil
}

func readChunkedBody(conn net.Conn, initial []byte) ([]byte, error) {
	buf := make([]byte, len(initial), len(initial)+4096)
	copy(buf, initial)
	bp := getBuf()
	defer putBuf(bp)
	tmp := *bp

	out := make([]byte, 0, 2048)
	pos := 0

	ensure := func(need int) error {
		for len(buf)-pos < need {
			if len(buf) > maxHTTPBodyBytes*2 {
				return fmt.Errorf("chunked stream too large")
			}
			n, err := conn.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if err != nil {
				if err == io.EOF && len(buf)-pos >= need {
					return nil
				}
				return err
			}
		}
		return nil
	}

	readLine := func() (string, error) {
		for {
			if idx := bytes.Index(buf[pos:], []byte("\r\n")); idx != -1 {
				line := string(buf[pos : pos+idx])
				pos += idx + 2
				return line, nil
			}
			if err := ensure(len(buf) - pos + 1); err != nil {
				return "", err
			}
		}
	}

	for {
		line, err := readLine()
		if err != nil {
			return out, err
		}
		if semi := strings.IndexByte(line, ';'); semi != -1 {
			line = line[:semi]
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || sz < 0 {
			return out, fmt.Errorf("invalid chunk size %q", line)
		}
		if sz == 0 {
			break
		}
		if int(sz) > maxHTTPBodyBytes-len(out) {
			sz = int64(maxHTTPBodyBytes - len(out))
		}
		if err := ensure(int(sz) + 2); err != nil {
			return out, err
		}
		out = append(out, buf[pos:pos+int(sz)]...)
		pos += int(sz) + 2
		if len(out) >= maxHTTPBodyBytes {
			break
		}
	}
	return out, nil
}

func maybeGunzip(headers map[string]string, body []byte) []byte {
	ce := strings.ToLower(headers["content-encoding"])
	if !strings.Contains(ce, "gzip") || len(body) == 0 {
		return body
	}
	gr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return body
	}
	defer gr.Close()
	dec, err := io.ReadAll(io.LimitReader(gr, maxHTTPBodyBytes))
	if err != nil {
		return body
	}
	return dec
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
