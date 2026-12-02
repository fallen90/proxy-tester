package parser

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"proxy-tester/internal/types"
)

// ParseLine parses a single proxy line in any common format:
//   - host:port
//   - user:pass@host:port
//   - host:port:user:pass
//   - scheme://[user[:pass]@]host:port
//   - [scheme://][user[:pass]@][ipv6]:port
func ParseLine(raw string, lineNum int, defaultScheme types.Protocol) (types.ProxySpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return types.ProxySpec{}, fmt.Errorf("empty line")
	}
	if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";") {
		return types.ProxySpec{}, fmt.Errorf("comment line")
	}

	// Strip trailing inline comments or metadata columns separated by whitespace
	// (e.g., "1.2.3.4:8080 # US" or "1.2.3.4:8080\tUS").
	work := stripTrailingMeta(trimmed)
	if work == "" {
		return types.ProxySpec{}, fmt.Errorf("empty after strip")
	}

	scheme := defaultScheme
	if scheme == "" {
		scheme = types.ProtoAuto
	}

	if idx := strings.Index(work, "://"); idx != -1 {
		rawScheme := strings.ToLower(strings.TrimSpace(work[:idx]))
		parsedScheme, ok := normalizeScheme(rawScheme)
		if !ok {
			return types.ProxySpec{}, fmt.Errorf("unsupported scheme %q", rawScheme)
		}
		scheme = parsedScheme
		work = work[idx+3:]
	}

	// Strip trailing path/slash if someone pasted "http://1.2.3.4:8080/"
	if slashIdx := strings.IndexByte(work, '/'); slashIdx != -1 {
		work = work[:slashIdx]
	}

	var user, pass string
	var hasAuth bool
	var hostPort string

	// Split authority on the LAST '@' so passwords containing literal '@' work.
	if atIdx := strings.LastIndexByte(work, '@'); atIdx != -1 {
		credPart := work[:atIdx]
		hostPort = work[atIdx+1:]
		hasAuth = true
		if colonIdx := strings.IndexByte(credPart, ':'); colonIdx != -1 {
			user = unescapeCred(credPart[:colonIdx])
			pass = unescapeCred(credPart[colonIdx+1:])
		} else {
			user = unescapeCred(credPart)
		}
	} else {
		hostPort = work
	}

	host, port, parsedUser, parsedPass, parsedAuth, err := parseHostPortOrQuad(hostPort, hasAuth)
	if err != nil {
		return types.ProxySpec{}, err
	}
	if !hasAuth && parsedAuth {
		hasAuth = true
		user = parsedUser
		pass = parsedPass
	}

	addr := net.JoinHostPort(host, port)
	return types.ProxySpec{
		RawLine:  trimmed,
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		HasAuth:  hasAuth,
		LineNum:  lineNum,
		Addr:     addr,
	}, nil
}

func stripTrailingMeta(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' || s[i] == ',' {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

func normalizeScheme(s string) (types.Protocol, bool) {
	switch s {
	case "http":
		return types.ProtoHTTP, true
	case "https":
		return types.ProtoHTTPS, true
	case "socks4":
		return types.ProtoSOCKS4, true
	case "socks4a":
		return types.ProtoSOCKS4a, true
	case "socks5":
		return types.ProtoSOCKS5, true
	case "socks5h":
		return types.ProtoSOCKS5h, true
	case "socks":
		return types.ProtoSOCKS, true
	default:
		return "", false
	}
}

func unescapeCred(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	u, err := url.PathUnescape(s)
	if err != nil {
		return s
	}
	return u
}

func parseHostPortOrQuad(s string, alreadyHasAuth bool) (host, port, user, pass string, hasAuth bool, err error) {
	if s == "" {
		return "", "", "", "", false, fmt.Errorf("missing host:port")
	}

	// Bracketed IPv6: [2001:db8::1]:1080 (or [2001:db8::1]:1080:user:pass)
	if strings.HasPrefix(s, "[") {
		endBracket := strings.IndexByte(s, ']')
		if endBracket == -1 {
			return "", "", "", "", false, fmt.Errorf("unclosed IPv6 bracket")
		}
		h := s[1:endBracket]
		if ip := net.ParseIP(h); ip == nil {
			return "", "", "", "", false, fmt.Errorf("invalid IPv6 host %q", h)
		}
		rest := s[endBracket+1:]
		if !strings.HasPrefix(rest, ":") {
			return "", "", "", "", false, fmt.Errorf("missing port after IPv6 host")
		}
		rest = rest[1:]
		if !alreadyHasAuth && strings.Count(rest, ":") >= 2 {
			parts := strings.SplitN(rest, ":", 3)
			if err := validatePort(parts[0]); err != nil {
				return "", "", "", "", false, err
			}
			return h, parts[0], unescapeCred(parts[1]), unescapeCred(parts[2]), true, nil
		}
		if err := validatePort(rest); err != nil {
			return "", "", "", "", false, err
		}
		return h, rest, "", "", false, nil
	}

	// Standard host:port
	if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
		if err := validateHost(h); err != nil {
			return "", "", "", "", false, err
		}
		if err := validatePort(p); err != nil {
			return "", "", "", "", false, err
		}
		return h, p, "", "", false, nil
	}

	// Check host:port:user:pass format (e.g., 1.2.3.4:8080:myuser:mypass)
	if !alreadyHasAuth && strings.Count(s, ":") >= 3 {
		parts := strings.SplitN(s, ":", 4)
		h, p, u, pw := parts[0], parts[1], parts[2], parts[3]
		if validateHost(h) == nil && validatePort(p) == nil && u != "" {
			return h, p, unescapeCred(u), unescapeCred(pw), true, nil
		}
	}

	return "", "", "", "", false, fmt.Errorf("invalid host:port %q", s)
}

func validateHost(h string) error {
	if h == "" {
		return fmt.Errorf("empty host")
	}
	if strings.ContainsAny(h, " \t\r\n/@\\") {
		return fmt.Errorf("invalid characters in host %q", h)
	}
	if ip := net.ParseIP(h); ip != nil {
		return nil
	}
	// Hostname must not contain colons (bare IPv6 without brackets fails here cleanly)
	if strings.ContainsRune(h, ':') {
		return fmt.Errorf("unbracketed IPv6 or invalid host %q", h)
	}
	return nil
}

func validatePort(p string) error {
	if p == "" {
		return fmt.Errorf("empty port")
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", p)
	}
	return nil
}

// StreamStats summarizes streaming file parsing metrics.
type StreamStats struct {
	TotalLines     int64
	InvalidLines   int64
	DuplicateLines int64
	UniqueQueued   int64
}

// StreamFile reads proxies line-by-line from path ("-" for stdin), deduplicating
// as it streams directly into outCh for zero-delay pipeline startup.
func StreamFile(ctx context.Context, path string, defaultScheme types.Protocol, outCh chan<- types.ProxySpec) (StreamStats, error) {
	var r io.ReadCloser
	if path == "-" {
		r = io.NopCloser(os.Stdin)
	} else {
		f, err := os.Open(path)
		if err != nil {
			return StreamStats{}, err
		}
		r = f
	}
	defer r.Close()
	return StreamReader(ctx, r, defaultScheme, outCh)
}

// StreamReader parses lines from any io.Reader, sending deduplicated ProxySpecs to outCh.
func StreamReader(ctx context.Context, r io.Reader, defaultScheme types.Protocol, outCh chan<- types.ProxySpec) (StreamStats, error) {
	var stats StreamStats
	seen := make(map[string]struct{}, 4096)

	scanner := bufio.NewScanner(r)
	// Support lines up to 1MB (handles long credentials or dirty proxy dumps safely)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		stats.TotalLines++

		spec, err := ParseLine(trimmed, lineNum, defaultScheme)
		if err != nil {
			stats.InvalidLines++
			continue
		}

		key := spec.Key()
		if _, exists := seen[key]; exists {
			stats.DuplicateLines++
			continue
		}
		seen[key] = struct{}{}
		stats.UniqueQueued++

		select {
		case outCh <- spec:
		case <-ctx.Done():
			return stats, ctx.Err()
		}
	}

	if err := scanner.Err(); err != nil {
		return stats, err
	}
	return stats, nil
}
