package judge

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proxy-tester/internal/types"
)

const (
	// ProbeUserAgent is clean and compact while keeping request payloads tiny.
	ProbeUserAgent = "Mozilla/5.0 (compatible; ProxyProbe/1.0)"
)

// DefaultHTTPJudges are fast, header-echoing public judges for plain HTTP & tunnel verification.
var DefaultHTTPJudges = []string{
	"http://httpbin.org/get",
	"http://azenv.net/",
	"http://httpheader.net/azenv.php",
	"http://proxyjudge.us/",
}

// DefaultHTTPSJudges are fast, header-echoing HTTPS judges for TLS tunnel verification.
var DefaultHTTPSJudges = []string{
	"https://httpbin.org/get",
	"https://httpheader.net/azenv.php",
	"https://wfuchs.de/azenv.php",
}

// FastPingHTTPJudges are ultra-low-latency endpoints when anonymity checks are disabled.
var FastPingHTTPJudges = []string{
	"http://www.gstatic.com/generate_204",
	"http://1.1.1.1/cdn-cgi/trace",
}

// FastPingHTTPSJudges are ultra-low-latency HTTPS endpoints when anonymity checks are disabled.
var FastPingHTTPSJudges = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://www.gstatic.com/generate_204",
}

var ipLeakingHeaders = map[string]struct{}{
	"x-forwarded-for":     {},
	"forwarded-for":       {},
	"x-forwarded":         {},
	"forwarded":           {},
	"client-ip":           {},
	"true-client-ip":      {},
	"x-real-ip":           {},
	"x-client-ip":         {},
	"cf-connecting-ip":    {},
	"x-originating-ip":    {},
	"x-remote-ip":         {},
	"x-remote-addr":       {},
	"x-cluster-client-ip": {},
	"remote-addr":         {},
}

var proxyRevealingHeaders = map[string]struct{}{
	"via":                {},
	"proxy-connection":   {},
	"x-proxy-id":         {},
	"x-proxy-connection": {},
	"proxy-agent":        {},
	"x-bluecoat-via":     {},
	"x-cache":            {},
	"x-cache-lookup":     {},
	"x-squid-error":      {},
	"max-forwards":       {},
	"x-forwarded-host":   {},
	"x-forwarded-proto":  {},
	"x-forwarded-port":   {},
	"x-forwarded-server": {},
	"x-varnish":          {},
	"proxy-authenticate": {},
	"x-tinyproxy":        {},
}

// Target represents a calibrated, pre-resolved judge endpoint ready for wire-level probing.
type Target struct {
	RawURL          string
	Scheme          string // "http" or "https"
	Host            string // hostname without port
	HostHeader      string // host[:port] for HTTP Host header
	Port            string
	Path            string
	Format          string // "azenv", "httpbin", "cftrace", "status204", "auto"
	ResolvedIPv4    net.IP
	ResolvedIPStr   string
	DirectLatencyMs float64
	Healthy         bool
	IsLoopback      bool
	BaselineHeaders map[string]string
	Error           string

	// Pre-computed wire HTTP GET bytes to avoid per-check string formatting
	RawGETBytes []byte

	// Circuit-breaker state
	cooldownUntil atomic.Int64 // unix nanos
	consecFails   atomic.Int32
}

// Pool manages calibrated HTTP and HTTPS judge targets and real-IP baseline.
type Pool struct {
	httpTargets  []*Target
	httpsTargets []*Target
	realIP       string
	checkAnon    bool
	httpIdx      atomic.Uint64
	httpsIdx     atomic.Uint64
	mu           sync.RWMutex
}

// Options configures judge pool calibration.
type Options struct {
	HTTPJudges         []string
	HTTPSJudges        []string
	CheckAnonymity     bool
	InsecureSkipVerify bool
	CalibrationTimeout time.Duration
	SkipCalibration    bool
}

// NewPool creates and calibrates a judge pool.
func NewPool(ctx context.Context, opts Options) (*Pool, error) {
	if opts.CalibrationTimeout <= 0 {
		opts.CalibrationTimeout = 4 * time.Second
	}

	httpURLs := opts.HTTPJudges
	httpsURLs := opts.HTTPSJudges
	if len(httpURLs) == 0 && len(httpsURLs) == 0 {
		if opts.CheckAnonymity {
			httpURLs = DefaultHTTPJudges
			httpsURLs = DefaultHTTPSJudges
		} else {
			httpURLs = FastPingHTTPJudges
			httpsURLs = FastPingHTTPSJudges
		}
	}

	p := &Pool{
		checkAnon: opts.CheckAnonymity,
	}

	allHTTP := make([]*Target, 0, len(httpURLs))
	for _, u := range httpURLs {
		t, err := parseTarget(u, opts.CheckAnonymity)
		if err == nil {
			allHTTP = append(allHTTP, t)
		}
	}
	allHTTPS := make([]*Target, 0, len(httpsURLs))
	for _, u := range httpsURLs {
		t, err := parseTarget(u, opts.CheckAnonymity)
		if err == nil {
			allHTTPS = append(allHTTPS, t)
		}
	}

	if len(allHTTP) == 0 && len(allHTTPS) == 0 {
		return nil, errors.New("no valid judge URLs configured")
	}

	if opts.SkipCalibration {
		for _, t := range allHTTP {
			resolveTargetIP(ctx, t)
			t.Healthy = true
		}
		for _, t := range allHTTPS {
			resolveTargetIP(ctx, t)
			t.Healthy = true
		}
		p.httpTargets = allHTTP
		p.httpsTargets = allHTTPS
		return p, nil
	}

	// Calibrate all judges concurrently
	all := make([]*Target, 0, len(allHTTP)+len(allHTTPS))
	all = append(all, allHTTP...)
	all = append(all, allHTTPS...)

	var wg sync.WaitGroup
	ipVotes := make(map[string]int)
	var ipMu sync.Mutex

	for _, t := range all {
		wg.Add(1)
		go func(tgt *Target) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, opts.CalibrationTimeout)
			defer cancel()
			ip := calibrateTarget(cctx, tgt, opts.InsecureSkipVerify)
			if tgt.Healthy && ip != "" {
				ipMu.Lock()
				ipVotes[ip]++
				ipMu.Unlock()
			}
		}(t)
	}
	wg.Wait()

	// Determine real public IP by consensus vote across healthy judges
	bestIP := ""
	bestVotes := 0
	for ip, votes := range ipVotes {
		if votes > bestVotes {
			bestVotes = votes
			bestIP = ip
		}
	}
	p.realIP = bestIP

	p.httpTargets = filterAndSortTargets(allHTTP)
	p.httpsTargets = filterAndSortTargets(allHTTPS)

	return p, nil
}

func filterAndSortTargets(list []*Target) []*Target {
	healthy := make([]*Target, 0, len(list))
	for _, t := range list {
		if t.Healthy {
			healthy = append(healthy, t)
		}
	}
	// If all failed calibration (e.g., temporary local restriction), keep original list as fallback
	if len(healthy) == 0 {
		healthy = append(healthy, list...)
	}
	sort.Slice(healthy, func(i, j int) bool {
		if healthy[i].Healthy != healthy[j].Healthy {
			return healthy[i].Healthy
		}
		return healthy[i].DirectLatencyMs < healthy[j].DirectLatencyMs
	})
	return healthy
}

func parseTarget(rawURL string, checkAnon bool) (*Target, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported judge scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("empty host in judge URL %q", rawURL)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	hostHeader := u.Host
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	format := detectFormatHint(u, checkAnon)
	isLoop := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		isLoop = true
	}

	t := &Target{
		RawURL:          rawURL,
		Scheme:          u.Scheme,
		Host:            host,
		HostHeader:      hostHeader,
		Port:            port,
		Path:            path,
		Format:          format,
		IsLoopback:      isLoop,
		BaselineHeaders: make(map[string]string),
	}
	// Prebuild exact HTTP/1.1 GET request bytes for tunnels (SOCKS4/SOCKS5/CONNECT/HTTPS-TLS)
	t.RawGETBytes = []byte(fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
		t.Path, t.HostHeader, ProbeUserAgent,
	))
	return t, nil
}

func detectFormatHint(u *url.URL, checkAnon bool) string {
	low := strings.ToLower(u.String())
	switch {
	case strings.Contains(low, "generate_204"):
		return "status204"
	case strings.Contains(low, "cdn-cgi/trace"):
		return "cftrace"
	case strings.Contains(low, "azenv") || strings.Contains(low, "proxyjudge"):
		return "azenv"
	case strings.Contains(low, "httpbin") || strings.Contains(low, "postman-echo") || strings.Contains(low, "ifconfig"):
		return "httpbin"
	default:
		if !checkAnon {
			return "auto"
		}
		return "auto"
	}
}

func resolveTargetIP(ctx context.Context, t *Target) {
	if ip := net.ParseIP(t.Host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			t.ResolvedIPv4 = ip4
			t.ResolvedIPStr = ip4.String()
		}
		return
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", t.Host)
	if err == nil && len(ips) > 0 {
		if ip4 := ips[0].To4(); ip4 != nil {
			t.ResolvedIPv4 = ip4
			t.ResolvedIPStr = ip4.String()
		}
	}
}

func calibrateTarget(ctx context.Context, t *Target, insecure bool) string {
	resolveTargetIP(ctx, t)

	tr := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: insecure},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.RawURL, nil)
	if err != nil {
		t.Error = err.Error()
		return ""
	}
	req.Header.Set("User-Agent", ProbeUserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Connection", "close")

	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		t.Error = err.Error()
		return ""
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		t.Error = err.Error()
		return ""
	}

	parsed, ok := ParseResponse(t, resp.StatusCode, body)
	if !ok {
		t.Error = fmt.Sprintf("unexpected status %d or unrecognized judge payload", resp.StatusCode)
		return ""
	}

	t.Healthy = true
	t.DirectLatencyMs = float64(elapsed.Microseconds()) / 1000.0
	for k, v := range parsed.Headers {
		t.BaselineHeaders[k] = v
	}
	return parsed.ExitIP
}

// RealIP returns the discovered direct public IP of this machine.
func (p *Pool) RealIP() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.realIP
}

// CheckAnonymity reports whether anonymity inspection is active.
func (p *Pool) CheckAnonymity() bool {
	return p.checkAnon
}

// Snapshot returns health info for all configured judges (used in reports).
func (p *Pool) Snapshot() []types.JudgeHealth {
	out := make([]types.JudgeHealth, 0, len(p.httpTargets)+len(p.httpsTargets))
	for _, t := range append(append([]*Target(nil), p.httpTargets...), p.httpsTargets...) {
		bHeaders := make([]string, 0, len(t.BaselineHeaders))
		for k, v := range t.BaselineHeaders {
			if _, leak := ipLeakingHeaders[k]; leak {
				bHeaders = append(bHeaders, k+": "+v)
			} else if _, rev := proxyRevealingHeaders[k]; rev {
				bHeaders = append(bHeaders, k+": "+v)
			}
		}
		sort.Strings(bHeaders)
		out = append(out, types.JudgeHealth{
			URL:             t.RawURL,
			Scheme:          t.Scheme,
			Host:            t.Host,
			Port:            t.Port,
			ResolvedIPStr:   t.ResolvedIPStr,
			Format:          t.Format,
			Healthy:         t.Healthy,
			DirectLatencyMs: t.DirectLatencyMs,
			BaselineHeaders: bHeaders,
			Error:           t.Error,
		})
	}
	return out
}

// PickHTTP selects an available HTTP judge via round-robin with circuit-breaker awareness.
func (p *Pool) PickHTTP(exclude string) *Target {
	if len(p.httpTargets) > 0 {
		return pickFrom(p.httpTargets, &p.httpIdx, exclude)
	}
	return pickFrom(p.httpsTargets, &p.httpsIdx, exclude)
}

// PickHTTPS selects an available HTTPS judge, falling back to HTTP targets if none configured.
func (p *Pool) PickHTTPS(exclude string) *Target {
	if len(p.httpsTargets) > 0 {
		return pickFrom(p.httpsTargets, &p.httpsIdx, exclude)
	}
	return pickFrom(p.httpTargets, &p.httpIdx, exclude)
}

func pickFrom(list []*Target, idx *atomic.Uint64, exclude string) *Target {
	n := len(list)
	if n == 0 {
		return nil
	}
	now := time.Now().UnixNano()
	start := int(idx.Add(1)-1) % n

	var fallback *Target
	for i := 0; i < n; i++ {
		cand := list[(start+i)%n]
		if cand.RawURL == exclude {
			continue
		}
		if fallback == nil {
			fallback = cand
		}
		if cand.cooldownUntil.Load() <= now {
			return cand
		}
	}
	if fallback != nil {
		return fallback
	}
	return list[start]
}

// ReportFailure trips a short cooldown if a judge begins returning rate limits/5xx.
func (p *Pool) ReportFailure(t *Target) {
	if t == nil {
		return
	}
	if t.consecFails.Add(1) >= 8 {
		t.cooldownUntil.Store(time.Now().Add(4 * time.Second).UnixNano())
		t.consecFails.Store(0)
	}
}

// ReportSuccess clears consecutive failure count for a judge.
func (p *Pool) ReportSuccess(t *Target) {
	if t == nil {
		return
	}
	t.consecFails.Store(0)
}

// ParsedResponse holds normalized judge output.
type ParsedResponse struct {
	ExitIP  string
	Headers map[string]string
}

// ParseResponse validates that status + body actually originated from the expected judge
// (preventing captive portals, login pages, or ad-injectors from causing false positives).
func ParseResponse(t *Target, statusCode int, body []byte) (ParsedResponse, bool) {
	res := ParsedResponse{
		Headers: make(map[string]string),
	}

	if t.Format == "status204" {
		if statusCode == 204 {
			return res, true
		}
		return res, false
	}

	if statusCode < 200 || statusCode >= 300 {
		return res, false
	}

	if t.Format == "cftrace" {
		return parseCFTrace(body)
	}

	if t.Format == "httpbin" || (t.Format == "auto" && bytes.HasPrefix(bytes.TrimSpace(body), []byte{'{'})) {
		if parsed, ok := parseJSONJudge(body); ok {
			return parsed, true
		}
		if t.Format == "httpbin" {
			return res, false
		}
	}

	if parsed, ok := parseAZENV(body); ok {
		return parsed, true
	}

	return res, false
}

func parseCFTrace(body []byte) (ParsedResponse, bool) {
	res := ParsedResponse{Headers: make(map[string]string)}
	lines := strings.Split(string(body), "\n")
	hasFL := false
	for _, line := range lines {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
				res.ExitIP = ip.String()
			}
		case "fl":
			hasFL = true
		}
	}
	return res, hasFL && res.ExitIP != ""
}

func parseJSONJudge(body []byte) (ParsedResponse, bool) {
	res := ParsedResponse{Headers: make(map[string]string)}
	var payload struct {
		Origin  string            `json:"origin"`
		IP      string            `json:"ip"`
		Query   string            `json:"query"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return res, false
	}

	for k, v := range payload.Headers {
		res.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}

	rawIP := payload.Origin
	if rawIP == "" {
		rawIP = payload.IP
	}
	if rawIP == "" {
		rawIP = payload.Query
	}

	// httpbin puts comma-separated X-Forwarded-For + remote IP into "origin".
	if rawIP != "" {
		parts := strings.Split(rawIP, ",")
		// Last valid IP is typically the connecting peer, while earlier ones may be XFF
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if ip := net.ParseIP(cand); ip != nil {
				res.ExitIP = ip.String()
				break
			}
		}
		if len(parts) > 1 {
			// Ensure X-Forwarded-For / multi-origin visibility is captured even if omitted
			if _, exists := res.Headers["x-forwarded-for"]; !exists {
				res.Headers["x-forwarded-for"] = rawIP
			}
		}
	}

	if len(res.Headers) == 0 && res.ExitIP == "" {
		return res, false
	}
	return res, true
}

func parseAZENV(body []byte) (ParsedResponse, bool) {
	res := ParsedResponse{Headers: make(map[string]string)}
	text := string(body)

	// Guard against HTML login pages / unrelated HTML sites
	hasRemoteAddr := false
	hasRequestSignal := false

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "<") {
			continue
		}
		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eqIdx])
		val := strings.TrimSpace(line[eqIdx+1:])

		switch key {
		case "REMOTE_ADDR":
			if ip := net.ParseIP(val); ip != nil {
				res.ExitIP = ip.String()
				hasRemoteAddr = true
			}
		case "REQUEST_METHOD", "HTTP_HOST", "REQUEST_URI":
			hasRequestSignal = true
		}

		if strings.HasPrefix(key, "HTTP_") {
			hdrName := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(key, "HTTP_"), "_", "-"))
			res.Headers[hdrName] = val
		}
	}

	if !hasRemoteAddr || !hasRequestSignal {
		return res, false
	}
	return res, true
}

// EvaluateAnonymity compares the proxy's judge response against our direct baseline.
func (p *Pool) EvaluateAnonymity(t *Target, parsed ParsedResponse) (types.Anonymity, []string) {
	if !p.checkAnon || t.Format == "status204" {
		return types.AnonUnknown, nil
	}

	realIP := p.RealIP()
	leaked := make([]string, 0, 4)
	isTransparent := false
	isAnonymous := false

	for k, v := range parsed.Headers {
		if baseVal, inBase := t.BaselineHeaders[k]; inBase && baseVal == v {
			continue
		}
		if v == "" {
			continue
		}
		if _, isLeakHdr := ipLeakingHeaders[k]; isLeakHdr {
			leaked = append(leaked, k+": "+v)
			if realIP != "" && containsIP(v, realIP) {
				isTransparent = true
			} else {
				isAnonymous = true
			}
			continue
		}
		if _, isProxyHdr := proxyRevealingHeaders[k]; isProxyHdr {
			leaked = append(leaked, k+": "+v)
			if realIP != "" && containsIP(v, realIP) {
				isTransparent = true
			} else {
				isAnonymous = true
			}
		}
	}

	if realIP != "" && parsed.ExitIP == realIP && !t.IsLoopback {
		isTransparent = true
	}

	sort.Strings(leaked)

	switch {
	case isTransparent:
		return types.AnonTransparent, leaked
	case isAnonymous:
		return types.AnonAnonymous, leaked
	default:
		return types.AnonElite, leaked
	}
}

func containsIP(headerVal, targetIP string) bool {
	if targetIP == "" {
		return false
	}
	return strings.Contains(headerVal, targetIP)
}

// DecodeBodyIfGzip inflates gzip payloads when a proxy/server ignores Accept-Encoding: identity.
func DecodeBodyIfGzip(headers map[string]string, raw []byte) []byte {
	if ce := strings.ToLower(headers["content-encoding"]); !strings.Contains(ce, "gzip") {
		return raw
	}
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return raw
	}
	defer gr.Close()
	out, err := io.ReadAll(io.LimitReader(gr, 64*1024))
	if err != nil {
		return raw
	}
	return out
}

// HTTPStatusError formats an HTTP error cleanly.
func HTTPStatusError(code int) string {
	return "HTTP " + strconv.Itoa(code)
}
