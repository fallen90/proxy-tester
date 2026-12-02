package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"proxy-tester/internal/judge"
	"proxy-tester/internal/parser"
	"proxy-tester/internal/types"
)

func startTestHTTPProxy(t *testing.T, expectedAuth string, injectHeader string, captivePortal bool, tlsWrap bool, delay time.Duration) string {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if delay > 0 {
			time.Sleep(delay)
		}
		if expectedAuth != "" {
			got := r.Header.Get("Proxy-Authorization")
			want := "Basic " + base64.StdEncoding.EncodeToString([]byte(expectedAuth))
			if got != want {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
		}
		if captivePortal {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>Captive Portal Login</body></html>"))
			return
		}
		if r.Method == http.MethodConnect {
			destConn, err := net.DialTimeout("tcp", r.Host, 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				destConn.Close()
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			clientConn, bufRW, err := hj.Hijack()
			if err != nil {
				destConn.Close()
				return
			}
			_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() {
				defer destConn.Close()
				defer clientConn.Close()
				_, _ = io.Copy(destConn, bufRW)
			}()
			go func() {
				defer destConn.Close()
				defer clientConn.Close()
				_, _ = io.Copy(clientConn, destConn)
			}()
			return
		}

		req, err := http.NewRequest(r.Method, r.RequestURI, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Header = r.Header.Clone()
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		if injectHeader != "" {
			k, v, _ := strings.Cut(injectHeader, ":")
			req.Header.Set(strings.TrimSpace(k), strings.TrimSpace(v))
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})

	var ln net.Listener
	var err error
	if tlsWrap {
		tlsCfg, terr := judge.GenerateSelfSignedTLS("127.0.0.1")
		if terr != nil {
			t.Fatal(terr)
		}
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func startTestSOCKS5Proxy(t *testing.T, wantUser, wantPass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5Conn(c, wantUser, wantPass)
		}
	}()
	return ln.Addr().String()
}

func handleSOCKS5Conn(c net.Conn, wantUser, wantPass string) {
	defer c.Close()
	br := bufio.NewReader(c)
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nmethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, nmethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	requireAuth := wantUser != "" || wantPass != ""
	if requireAuth {
		has02 := false
		for _, m := range methods {
			if m == 0x02 {
				has02 = true
			}
		}
		if !has02 {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		u := make([]byte, hdr[1])
		if _, err := io.ReadFull(br, u); err != nil {
			return
		}
		plen, err := br.ReadByte()
		if err != nil {
			return
		}
		p := make([]byte, plen)
		if _, err := io.ReadFull(br, p); err != nil {
			return
		}
		if string(u) != wantUser || string(p) != wantPass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil {
		return
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		d := make([]byte, l)
		if _, err := io.ReadFull(br, d); err != nil {
			return
		}
		host = string(d)
	default:
		return
	}
	var portB [2]byte
	if _, err := io.ReadFull(br, portB[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB[:])
	target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconvItoa(int(port))), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(target, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, target); done <- struct{}{} }()
	<-done
}

func startTestSOCKS4Proxy(t *testing.T, expectedUserID string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var hdr [8]byte
				if _, err := io.ReadFull(br, hdr[:]); err != nil {
					return
				}
				if hdr[0] != 0x04 || hdr[1] != 0x01 {
					return
				}
				port := binary.BigEndian.Uint16(hdr[2:4])
				uid, err := br.ReadString(0x00)
				if err != nil {
					return
				}
				uid = strings.TrimSuffix(uid, "\x00")
				if expectedUserID != "" && uid != expectedUserID {
					_, _ = conn.Write([]byte{0x00, 0x5D, 0, 0, 0, 0, 0, 0})
					return
				}
				host := net.IP(hdr[4:8]).String()
				if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
					dom, err := br.ReadString(0x00)
					if err != nil {
						return
					}
					host = strings.TrimSuffix(dom, "\x00")
				}
				target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconvItoa(int(port))), 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
					return
				}
				defer target.Close()
				_, _ = conn.Write([]byte{0x00, 0x5A, hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(target, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, target); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String()
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestAllProtocolsAndAutoDetection(t *testing.T) {
	httpJudge := httptest.NewServer(judge.NewHandler())
	defer httpJudge.Close()

	httpsJudge := httptest.NewTLSServer(judge.NewHandler())
	defer httpsJudge.Close()

	pool, err := judge.NewPool(context.Background(), judge.Options{
		HTTPJudges:         []string{httpJudge.URL + "/azenv.php"},
		HTTPSJudges:        []string{httpsJudge.URL + "/get"},
		CheckAnonymity:     true,
		InsecureSkipVerify: true,
		CalibrationTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		Timeout:            1500 * time.Millisecond,
		MaxLatency:         1500 * time.Millisecond,
		FastClose:          true,
		InsecureTargetTLS:  true,
		TargetSessionCache: tls.NewLRUClientSessionCache(128),
	}

	httpElite := startTestHTTPProxy(t, "", "", false, false, 0)
	httpAnon := startTestHTTPProxy(t, "", "Via: 1.1 squid", false, false, 0)
	httpTrans := startTestHTTPProxy(t, "", "X-Forwarded-For: "+pool.RealIP(), false, false, 0)
	httpAuth := startTestHTTPProxy(t, "alice:pass123", "", false, false, 0)
	httpCaptive := startTestHTTPProxy(t, "", "", true, false, 0)
	httpSlow := startTestHTTPProxy(t, "", "", false, false, 400*time.Millisecond)
	httpsTLSProxy := startTestHTTPProxy(t, "u1:p1", "", false, true, 0)
	socks5NoAuth := startTestSOCKS5Proxy(t, "", "")
	socks5Auth := startTestSOCKS5Proxy(t, "s5user", "s5pass")
	socks4Auth := startTestSOCKS4Proxy(t, "s4uid")

	// Tarpit socket that accepts TCP and never writes back
	tarpitLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tarpitLn.Close()
	go func() {
		for {
			c, err := tarpitLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				time.Sleep(5 * time.Second)
				conn.Close()
			}(c)
		}
	}()

	cases := []struct {
		name      string
		line      string
		wantOK    bool
		wantProto types.Protocol
		wantAnon  types.Anonymity
		wantHTTPS bool
		wantFail  types.FailureCategory
	}{
		{"http elite + connect auto", httpElite, true, types.ProtoHTTP, types.AnonElite, true, ""},
		{"http anonymous", "http://" + httpAnon, true, types.ProtoHTTP, types.AnonAnonymous, true, ""},
		{"http transparent", "http://" + httpTrans, true, types.ProtoHTTP, types.AnonTransparent, true, ""},
		{"http inline auth success", "alice:pass123@" + httpAuth, true, types.ProtoHTTP, types.AnonElite, true, ""},
		{"http wrong auth", "alice:wrong@" + httpAuth, false, "", "", false, types.FailAuthFailed},
		{"http missing auth", "http://" + httpAuth, false, "", "", false, types.FailAuthRequired},
		{"captive portal rejected", "http://" + httpCaptive, false, "", "", false, types.FailBadResponse},
		{"https tls-to-proxy auth", "https://u1:p1@" + httpsTLSProxy, true, types.ProtoHTTPS, types.AnonElite, true, ""},
		{"socks5 auto-detected", socks5NoAuth, true, types.ProtoSOCKS5, types.AnonElite, false, ""},
		{"socks5 inline auth", "s5user:s5pass@" + socks5Auth, true, types.ProtoSOCKS5, types.AnonElite, false, ""},
		{"socks5 bad auth", "s5user:bad@" + socks5Auth, false, "", "", false, types.FailAuthFailed},
		{"socks4 auto-detected with userid", "s4uid@" + socks4Auth, true, types.ProtoSOCKS4, types.AnonElite, false, ""},
		{"tarpit times out cleanly", tarpitLn.Addr().String(), false, "", "", false, types.FailTimeout},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := parser.ParseLine(tc.line, 1, types.ProtoAuto)
			if err != nil {
				t.Fatalf("ParseLine error: %v", err)
			}
			cCopy := *cfg
			res := Probe(context.Background(), spec, pool, &cCopy)
			if res.Working != tc.wantOK {
				t.Fatalf("Working = %v, want %v (proto=%s fail=%s err=%s)", res.Working, tc.wantOK, res.Protocol, res.FailureReason, res.ErrorDetail)
			}
			if tc.wantOK {
				if res.Protocol != tc.wantProto {
					t.Fatalf("Protocol = %s, want %s", res.Protocol, tc.wantProto)
				}
				if res.Anonymity != tc.wantAnon {
					t.Fatalf("Anonymity = %s, want %s (leaks=%v)", res.Anonymity, tc.wantAnon, res.LeakedHeaders)
				}
				if tc.wantHTTPS && !res.SupportsHTTPS {
					t.Fatalf("expected SupportsHTTPS=true")
				}
			} else if tc.wantFail != "" && res.FailureReason != tc.wantFail {
				t.Fatalf("FailureReason = %s, want %s (detail=%s)", res.FailureReason, tc.wantFail, res.ErrorDetail)
			}
		})
	}

	// Verify max-latency and min-latency gates
	t.Run("max latency rejects slow valid proxy", func(t *testing.T) {
		spec, _ := parser.ParseLine("http://"+httpSlow, 1, types.ProtoAuto)
		c := *cfg
		c.MaxLatency = 150 * time.Millisecond
		res := Probe(context.Background(), spec, pool, &c)
		if res.Working || res.FailureReason != types.FailTooSlow {
			t.Fatalf("expected FailTooSlow, got working=%v reason=%s latency=%s", res.Working, res.FailureReason, res.Latency)
		}
	})

	t.Run("min latency rejects unrealistically fast proxy", func(t *testing.T) {
		spec, _ := parser.ParseLine("http://"+httpElite, 1, types.ProtoAuto)
		c := *cfg
		c.MinLatency = 500 * time.Millisecond
		res := Probe(context.Background(), spec, pool, &c)
		if res.Working || res.FailureReason != types.FailTooFast {
			t.Fatalf("expected FailTooFast, got working=%v reason=%s latency=%s", res.Working, res.FailureReason, res.Latency)
		}
	})

	t.Run("filter transparent rejects transparent proxy and keeps elite/anonymous", func(t *testing.T) {
		c := *cfg
		c.FilterTransparent = true

		transSpec, _ := parser.ParseLine("http://"+httpTrans, 1, types.ProtoAuto)
		transRes := Probe(context.Background(), transSpec, pool, &c)
		if transRes.Working || transRes.FailureReason != types.FailTransparent {
			t.Fatalf("expected FailTransparent, got working=%v reason=%s err=%s", transRes.Working, transRes.FailureReason, transRes.ErrorDetail)
		}
		if transRes.Anonymity != types.AnonTransparent || len(transRes.LeakedHeaders) == 0 {
			t.Fatalf("expected preserved AnonTransparent telemetry and leaked headers, got anon=%s leaks=%v", transRes.Anonymity, transRes.LeakedHeaders)
		}

		for _, addr := range []string{httpElite, httpAnon} {
			s, _ := parser.ParseLine("http://"+addr, 1, types.ProtoAuto)
			r := Probe(context.Background(), s, pool, &c)
			if !r.Working {
				t.Fatalf("expected %s to remain valid with FilterTransparent=true, got fail=%s err=%s", addr, r.FailureReason, r.ErrorDetail)
			}
		}
	})
}
