package judge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"
)

// NewHandler builds a lightweight, ultra-fast AZENV / JSON proxy judge HTTP handler.
func NewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		remoteIP, remotePort, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			remoteIP = r.RemoteAddr
			remotePort = ""
		}

		if r.URL.Path == "/get" || r.URL.Query().Get("format") == "json" {
			hdrs := make(map[string]string, len(r.Header)+1)
			hdrs["Host"] = r.Host
			for k, vals := range r.Header {
				hdrs[k] = strings.Join(vals, ", ")
			}
			origin := remoteIP
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				origin = xff + ", " + remoteIP
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"origin":  origin,
				"headers": hdrs,
				"method":  r.Method,
				"url":     "http://" + r.Host + r.RequestURI,
			})
			return
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var b strings.Builder
		b.Grow(512)
		b.WriteString("REMOTE_ADDR = ")
		b.WriteString(remoteIP)
		b.WriteByte('\n')
		if remotePort != "" {
			b.WriteString("REMOTE_PORT = ")
			b.WriteString(remotePort)
			b.WriteByte('\n')
		}
		b.WriteString("REQUEST_METHOD = ")
		b.WriteString(r.Method)
		b.WriteByte('\n')
		b.WriteString("REQUEST_URI = ")
		b.WriteString(r.RequestURI)
		b.WriteByte('\n')
		b.WriteString("HTTP_HOST = ")
		b.WriteString(r.Host)
		b.WriteByte('\n')
		for k, vals := range r.Header {
			key := "HTTP_" + strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
			b.WriteString(key)
			b.WriteString(" = ")
			b.WriteString(strings.Join(vals, ", "))
			b.WriteByte('\n')
		}
		_, _ = w.Write([]byte(b.String()))
	})
}

// GenerateSelfSignedTLS generates a fast in-memory ECDSA P-256 TLS config for local/private judges.
func GenerateSelfSignedTLS(hosts ...string) (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "proxy-judge"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:     []string{"localhost"},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// Serve starts a standalone judge HTTP or HTTPS server until stopped.
func Serve(listenAddr string, useTLS bool) error {
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           NewHandler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	if !useTLS {
		return srv.ListenAndServe()
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		host = ""
	}
	tlsCfg, err := GenerateSelfSignedTLS(host)
	if err != nil {
		return fmt.Errorf("tls cert generation: %w", err)
	}
	srv.TLSConfig = tlsCfg
	ln, err := tls.Listen("tcp", listenAddr, tlsCfg)
	if err != nil {
		return err
	}
	return srv.Serve(ln)
}
