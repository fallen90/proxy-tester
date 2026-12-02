package types

import (
	"net"
	"strings"
	"time"
)

// Protocol represents the proxy wire protocol detected or requested.
type Protocol string

const (
	ProtoAuto         Protocol = "auto"
	ProtoSOCKS        Protocol = "socks" // Ambiguous SOCKS (probe SOCKS5 + SOCKS4)
	ProtoHTTP         Protocol = "http"
	ProtoHTTPS        Protocol = "https"         // TLS directly to proxy server
	ProtoHTTPSConnect Protocol = "https-connect" // HTTP proxy supporting CONNECT TLS tunneling
	ProtoSOCKS4       Protocol = "socks4"
	ProtoSOCKS4a      Protocol = "socks4a"
	ProtoSOCKS5       Protocol = "socks5"
	ProtoSOCKS5h      Protocol = "socks5h"
)

// CanonicalScheme returns the standard proxy URI scheme used by clients like curl/browsers.
func (p Protocol) CanonicalScheme() string {
	switch p {
	case ProtoHTTPS:
		return "https"
	case ProtoHTTPSConnect, ProtoHTTP:
		return "http"
	case ProtoSOCKS4, ProtoSOCKS4a:
		return "socks4"
	case ProtoSOCKS5, ProtoSOCKS5h:
		return "socks5"
	default:
		return string(p)
	}
}

// Anonymity classifies how well the proxy conceals client identity and proxy presence.
type Anonymity string

const (
	AnonElite       Anonymity = "elite"
	AnonAnonymous   Anonymity = "anonymous"
	AnonTransparent Anonymity = "transparent"
	AnonUnknown     Anonymity = "unknown"
)

// FailureCategory provides structured diagnostics for rejected/dead proxies.
type FailureCategory string

const (
	FailNone             FailureCategory = ""
	FailTimeout          FailureCategory = "timeout"
	FailConnRefused      FailureCategory = "connection_refused"
	FailUnreachable      FailureCategory = "unreachable"
	FailAuthRequired     FailureCategory = "auth_required"
	FailAuthFailed       FailureCategory = "auth_failed"
	FailProtocolMismatch FailureCategory = "protocol_mismatch"
	FailTLS              FailureCategory = "tls_error"
	FailBadResponse      FailureCategory = "bad_judge_response"
	FailHTTPStatus       FailureCategory = "http_status_error"
	FailTooSlow          FailureCategory = "exceeded_max_latency"
	FailTooFast          FailureCategory = "below_min_latency"
	FailTransparent      FailureCategory = "transparent"
	FailLocalSocket      FailureCategory = "local_socket_limit"
	FailCanceled         FailureCategory = "canceled"
	FailOther            FailureCategory = "other"
)

// ProxySpec is a parsed proxy target from input.
type ProxySpec struct {
	RawLine  string
	Scheme   Protocol // ProtoAuto if not explicitly given
	Host     string
	Port     string
	Username string
	Password string
	HasAuth  bool
	LineNum  int
	Addr     string // host:port (with brackets for IPv6)
}

// Key returns a canonical deduplication key for input deduplication.
func (p ProxySpec) Key() string {
	var b strings.Builder
	b.Grow(len(p.Scheme) + len(p.Addr) + len(p.Username) + len(p.Password) + 8)
	b.WriteString(string(p.Scheme))
	b.WriteByte('|')
	b.WriteString(strings.ToLower(p.Host))
	b.WriteByte(':')
	b.WriteString(p.Port)
	b.WriteByte('|')
	b.WriteString(p.Username)
	b.WriteByte(':')
	b.WriteString(p.Password)
	return b.String()
}

// FormatURI returns a normalized proxy URI string using the given protocol (or spec scheme).
func (p ProxySpec) FormatURI(proto Protocol, includeAuth bool) string {
	scheme := proto.CanonicalScheme()
	if scheme == "" || scheme == string(ProtoAuto) {
		scheme = "http"
	}
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	if includeAuth && p.HasAuth {
		b.WriteString(p.Username)
		if p.Password != "" || strings.Contains(p.RawLine, ":") {
			b.WriteByte(':')
			b.WriteString(p.Password)
		}
		b.WriteByte('@')
	}
	b.WriteString(p.Addr)
	return b.String()
}

// FormatHostPort returns [user:pass@]host:port.
func (p ProxySpec) FormatHostPort(includeAuth bool) string {
	if !includeAuth || !p.HasAuth {
		return p.Addr
	}
	if p.Password != "" {
		return p.Username + ":" + p.Password + "@" + p.Addr
	}
	return p.Username + "@" + p.Addr
}

// GeoInfo contains optional exit IP geolocation/ASN metadata.
type GeoInfo struct {
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	City        string `json:"city,omitempty"`
	ISP         string `json:"isp,omitempty"`
	ASN         string `json:"asn,omitempty"`
}

// ProbeResult contains complete telemetry and outcome for a single tested proxy.
type ProbeResult struct {
	Spec           ProxySpec       `json:"-"`
	Input          string          `json:"input"`
	NormalizedURI  string          `json:"uri"`
	HostPort       string          `json:"host_port"`
	HasAuth        bool            `json:"has_auth"`
	Username       string          `json:"username,omitempty"`
	Working        bool            `json:"working"`
	Protocol       Protocol        `json:"protocol"`
	SupportsHTTP   bool            `json:"supports_http"`
	SupportsHTTPS  bool            `json:"supports_https"` // Supports CONNECT :443 tunneling or TLS proxy
	SupportsSOCKS4 bool            `json:"supports_socks4"`
	SupportsSOCKS5 bool            `json:"supports_socks5"`
	Anonymity      Anonymity       `json:"anonymity"`
	ExitIP         string          `json:"exit_ip,omitempty"`
	LeakedHeaders  []string        `json:"leaked_headers,omitempty"`
	Latency        time.Duration   `json:"latency_ns"`
	LatencyMs      float64         `json:"latency_ms"`
	TCPMs          float64         `json:"tcp_ms"`
	HandshakeMs    float64         `json:"handshake_ms"`
	TTFBMs         float64         `json:"ttfb_ms"`
	JudgeUsed      string          `json:"judge_used,omitempty"`
	FailureReason  FailureCategory `json:"failure_reason,omitempty"`
	ErrorDetail    string          `json:"error_detail,omitempty"`
	Geo            *GeoInfo        `json:"geo,omitempty"`
	TestedAt       time.Time       `json:"tested_at"`
}

// OutputKey returns a canonical deduplication key for valid proxy output.
func (r ProbeResult) OutputKey() string {
	var b strings.Builder
	b.WriteString(r.Protocol.CanonicalScheme())
	b.WriteByte('|')
	b.WriteString(strings.ToLower(r.Spec.Host))
	b.WriteByte(':')
	b.WriteString(r.Spec.Port)
	b.WriteByte('|')
	b.WriteString(r.Spec.Username)
	b.WriteByte(':')
	b.WriteString(r.Spec.Password)
	return b.String()
}

// SystemProfile captures host OS capabilities used by the auto-scaler.
type SystemProfile struct {
	OS                   string `json:"os"`
	Arch                 string `json:"arch"`
	NumCPU               int    `json:"num_cpu"`
	SoftNoFile           uint64 `json:"soft_nofile"`
	HardNoFile           uint64 `json:"hard_nofile"`
	RaisedNoFile         uint64 `json:"raised_nofile"`
	EphemeralPortStart   int    `json:"ephemeral_port_start"`
	EphemeralPortEnd     int    `json:"ephemeral_port_end"`
	EphemeralPortsAvail  int    `json:"ephemeral_ports_avail"`
	TotalRAMBytes        uint64 `json:"total_ram_bytes"`
	RecommendedInitial   int    `json:"recommended_initial"`
	RecommendedMax       int    `json:"recommended_max"`
	EffectiveConcurrency int    `json:"effective_concurrency"`
	AutoScaled           bool   `json:"auto_scaled"`
}

// JudgeHealth records startup benchmark telemetry for a judge endpoint.
type JudgeHealth struct {
	URL             string   `json:"url"`
	Scheme          string   `json:"scheme"`
	Host            string   `json:"host"`
	Port            string   `json:"port"`
	ResolvedIPv4    net.IP   `json:"-"`
	ResolvedIPStr   string   `json:"resolved_ip,omitempty"`
	Format          string   `json:"format"`
	Healthy         bool     `json:"healthy"`
	DirectLatencyMs float64  `json:"direct_latency_ms"`
	RealIP          string   `json:"real_ip,omitempty"`
	BaselineHeaders []string `json:"baseline_headers,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// LatencyStats summarizes millisecond latency distribution across valid proxies.
type LatencyStats struct {
	MinMs float64 `json:"min_ms"`
	P50Ms float64 `json:"p50_ms"`
	AvgMs float64 `json:"avg_ms"`
	P90Ms float64 `json:"p90_ms"`
	P95Ms float64 `json:"p95_ms"`
	P99Ms float64 `json:"p99_ms"`
	MaxMs float64 `json:"max_ms"`
}

// ReportSummary holds full run metrics for CLI, JSON, and HTML reporting.
type ReportSummary struct {
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
	DurationMs       float64           `json:"duration_ms"`
	InputFile        string            `json:"input_file"`
	OutputTXT        string            `json:"output_txt"`
	OutputHTML       string            `json:"output_html"`
	OutputJSON       string            `json:"output_json,omitempty"`
	TotalLinesRead   int64             `json:"total_lines_read"`
	InvalidLines     int64             `json:"invalid_lines"`
	DuplicateInputs  int64             `json:"duplicate_inputs"`
	UniqueTested     int64             `json:"unique_tested"`
	ValidCount       int64             `json:"valid_count"`
	RejectedCount    int64             `json:"rejected_count"`
	DuplicateOutputs int64             `json:"duplicate_outputs"`
	SuccessRatePct   float64           `json:"success_rate_pct"`
	ThroughputPerSec float64           `json:"throughput_per_sec"`
	TimeoutMs        int64             `json:"timeout_ms"`
	MinLatencyMs     int64             `json:"min_latency_ms"`
	MaxLatencyMs     int64             `json:"max_latency_ms"`
	PeakConcurrency  int               `json:"peak_concurrency"`
	RealPublicIP     string            `json:"real_public_ip,omitempty"`
	System           SystemProfile     `json:"system"`
	Judges           []JudgeHealth     `json:"judges"`
	ProtocolCounts   map[string]int64  `json:"protocol_counts"`
	AnonymityCounts  map[string]int64  `json:"anonymity_counts"`
	FailureCounts    map[string]int64  `json:"failure_counts"`
	CountryCounts    map[string]int64  `json:"country_counts"`
	LatencyHistogram []HistogramBucket `json:"latency_histogram"`
	LatencyStats     LatencyStats      `json:"latency_stats"`
	FastestProxy     *ProbeResult      `json:"fastest_proxy,omitempty"`
}

// HistogramBucket represents one bin of the latency distribution chart.
type HistogramBucket struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}
