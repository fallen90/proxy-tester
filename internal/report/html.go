package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"proxy-tester/internal/types"
)

type htmlRow struct {
	URI        string   `json:"u"`
	Input      string   `json:"in"`
	HostPort   string   `json:"hp"`
	Working    bool     `json:"ok"`
	Protocol   string   `json:"pr"`
	Caps       []string `json:"cp,omitempty"`
	Anonymity  string   `json:"an"`
	LatencyMs  float64  `json:"ms"`
	TCPMs      float64  `json:"tcp"`
	Handshake  float64  `json:"hs"`
	TTFBMs     float64  `json:"ttfb"`
	ExitIP     string   `json:"ip,omitempty"`
	Country    string   `json:"cc,omitempty"`
	CountryNm  string   `json:"cn,omitempty"`
	ISP        string   `json:"isp,omitempty"`
	Judge      string   `json:"jg,omitempty"`
	FailReason string   `json:"fr,omitempty"`
	Detail     string   `json:"err,omitempty"`
	Leaks      []string `json:"lk,omitempty"`
	HasAuth    bool     `json:"au"`
}

type barItem struct {
	Label string
	Count int64
	Pct   float64
	Color string
}

type htmlViewData struct {
	Summary       types.ReportSummary
	RowsJSON      template.JS
	TruncatedDead int64
	IncludedRows  int
	ProtocolBars  []barItem
	AnonymityBars []barItem
	FailureBars   []barItem
	CountryBars   []barItem
	HistBars      []barItem
	RAMFormatted  string
	DurationSec   string
	HasGeo        bool
	HasFailures   bool
}

// WriteHTML generates a self-contained interactive HTML report.
func WriteHTML(path string, summary types.ReportSummary, valid, all []types.ProbeResult, maxDead int, redactAuth bool) error {
	if maxDead <= 0 {
		maxDead = 5000
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	rows := make([]htmlRow, 0, len(all))
	deadAdded := 0
	var truncatedDead int64

	// Include all deduplicated valid rows first (already sorted fastest -> slowest),
	// then include rejected rows up to maxDead so huge scans stay snappy in browsers.
	for _, r := range valid {
		rows = append(rows, toHTMLRow(r, redactAuth))
	}
	for _, r := range all {
		if r.Working {
			continue
		}
		if deadAdded >= maxDead {
			truncatedDead++
			continue
		}
		deadAdded++
		rows = append(rows, toHTMLRow(r, redactAuth))
	}

	jsonBytes, err := json.Marshal(rows)
	if err != nil {
		return err
	}

	data := htmlViewData{
		Summary:       summary,
		RowsJSON:      template.JS(jsonBytes),
		TruncatedDead: truncatedDead,
		IncludedRows:  len(rows),
		ProtocolBars:  mapToBars(summary.ProtocolCounts, summary.ValidCount, protoColors),
		AnonymityBars: mapToBars(summary.AnonymityCounts, summary.ValidCount, anonColors),
		FailureBars:   mapToBars(summary.FailureCounts, summary.RejectedCount, failColors),
		CountryBars:   topCountryBars(summary.CountryCounts, summary.ValidCount, 10),
		HistBars:      histToBars(summary.LatencyHistogram, summary.ValidCount),
		RAMFormatted:  formatBytes(summary.System.TotalRAMBytes),
		DurationSec:   fmt.Sprintf("%.2fs", summary.DurationMs/1000.0),
		HasGeo:        len(summary.CountryCounts) > 0,
		HasFailures:   len(summary.FailureCounts) > 0,
	}

	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"fmt1": func(v float64) string { return fmt.Sprintf("%.1f", v) },
		"fmt2": func(v float64) string { return fmt.Sprintf("%.2f", v) },
		"join": func(s []string) string { return strings.Join(s, ", ") },
	}).Parse(reportTemplate)
	if err != nil {
		return err
	}

	var out bytes.Buffer
	out.Grow(64 * 1024)
	if err := tmpl.Execute(&out, data); err != nil {
		return err
	}
	return os.WriteFile(path, out.Bytes(), 0o644)
}

func toHTMLRow(r types.ProbeResult, redactAuth bool) htmlRow {
	uri := r.NormalizedURI
	input := r.Input
	hp := r.HostPort
	if redactAuth && r.HasAuth {
		uri = r.Spec.FormatURI(r.Protocol, false)
		hp = r.Spec.FormatHostPort(false)
		input = r.Spec.FormatHostPort(false)
	}

	var caps []string
	if r.SupportsHTTP {
		caps = append(caps, "HTTP")
	}
	if r.SupportsHTTPS {
		caps = append(caps, "HTTPS")
	}
	if r.SupportsSOCKS5 {
		caps = append(caps, "SOCKS5")
	}
	if r.SupportsSOCKS4 {
		caps = append(caps, "SOCKS4")
	}

	var cc, cn, isp string
	if r.Geo != nil {
		cc = r.Geo.CountryCode
		cn = r.Geo.Country
		isp = r.Geo.ISP
	}

	return htmlRow{
		URI:        uri,
		Input:      input,
		HostPort:   hp,
		Working:    r.Working,
		Protocol:   string(r.Protocol),
		Caps:       caps,
		Anonymity:  string(r.Anonymity),
		LatencyMs:  round2(r.LatencyMs),
		TCPMs:      round2(r.TCPMs),
		Handshake:  round2(r.HandshakeMs),
		TTFBMs:     round2(r.TTFBMs),
		ExitIP:     r.ExitIP,
		Country:    cc,
		CountryNm:  cn,
		ISP:        isp,
		Judge:      r.JudgeUsed,
		FailReason: string(r.FailureReason),
		Detail:     r.ErrorDetail,
		Leaks:      r.LeakedHeaders,
		HasAuth:    r.HasAuth,
	}
}

func round2(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}

func protoColors(k string) string {
	switch k {
	case "socks5", "socks5h":
		return "#06b6d4"
	case "socks4", "socks4a":
		return "#3b82f6"
	case "https":
		return "#10b981"
	case "https-connect":
		return "#14b8a6"
	default:
		return "#8b5cf6"
	}
}

func anonColors(k string) string {
	switch k {
	case "elite":
		return "#10b981"
	case "anonymous":
		return "#f59e0b"
	case "transparent":
		return "#ef4444"
	default:
		return "#64748b"
	}
}

func failColors(k string) string {
	switch k {
	case "timeout", "exceeded_max_latency":
		return "#f59e0b"
	case "connection_refused", "unreachable":
		return "#ef4444"
	case "auth_required", "auth_failed":
		return "#a855f7"
	case "bad_judge_response", "tls_error":
		return "#ec4899"
	case "transparent":
		return "#f97316"
	default:
		return "#64748b"
	}
}

func mapToBars(m map[string]int64, total int64, colorFn func(string) string) []barItem {
	out := make([]barItem, 0, len(m))
	for k, v := range m {
		pct := 0.0
		if total > 0 {
			pct = float64(v) * 100.0 / float64(total)
		}
		out = append(out, barItem{
			Label: k,
			Count: v,
			Pct:   pct,
			Color: colorFn(k),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Label < out[j].Label
	})
	return out
}

func topCountryBars(m map[string]int64, total int64, limit int) []barItem {
	bars := mapToBars(m, total, func(string) string { return "#38bdf8" })
	if len(bars) > limit {
		return bars[:limit]
	}
	return bars
}

func histToBars(hist []types.HistogramBucket, total int64) []barItem {
	out := make([]barItem, 0, len(hist))
	for _, b := range hist {
		pct := 0.0
		if total > 0 {
			pct = float64(b.Count) * 100.0 / float64(total)
		}
		color := "#10b981"
		switch b.Label {
		case "500-1000ms":
			color = "#06b6d4"
		case "1000-2000ms":
			color = "#f59e0b"
		case "2000-3000ms", "3000ms+":
			color = "#ef4444"
		}
		out = append(out, barItem{
			Label: b.Label,
			Count: b.Count,
			Pct:   pct,
			Color: color,
		})
	}
	return out
}

func formatBytes(b uint64) string {
	if b == 0 {
		return "N/A"
	}
	const gb = 1024 * 1024 * 1024
	if b >= gb {
		return fmt.Sprintf("%.1f GB", float64(b)/float64(gb))
	}
	return fmt.Sprintf("%d MB", b/(1024*1024))
}

const reportTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Proxy Tester Report — {{.Summary.ValidCount}} Valid / {{.Summary.UniqueTested}} Tested</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #111827;
    --card-2: #161f33;
    --border: #1f2937;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --accent: #06b6d4;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #ef4444;
    --purple: #a855f7;
    --shadow: 0 8px 24px rgba(0,0,0,0.35);
  }
  body.light {
    --bg: #f8fafc;
    --card: #ffffff;
    --card-2: #f1f5f9;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --shadow: 0 4px 16px rgba(15,23,42,0.06);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.45;
  }
  .wrap { max-width: 1440px; margin: 0 auto; }
  .header {
    display: flex; flex-wrap: wrap; gap: 16px; justify-content: space-between; align-items: center;
    padding: 20px 24px; background: var(--card); border: 1px solid var(--border); border-radius: 14px;
    box-shadow: var(--shadow); margin-bottom: 20px;
  }
  .title h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.02em; }
  .subtitle { color: var(--muted); font-size: 0.85rem; margin-top: 4px; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; }
  .btn {
    border: 1px solid var(--border); background: var(--card-2); color: var(--text);
    padding: 8px 14px; border-radius: 8px; font-size: 0.85rem; font-weight: 600;
    cursor: pointer; transition: transform .08s, border-color .15s;
  }
  .btn:hover { border-color: var(--accent); transform: translateY(-1px); }
  .btn.primary { background: var(--accent); color: #041019; border-color: var(--accent); }
  .kpi-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px; margin-bottom: 20px;
  }
  .kpi {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 16px 18px; box-shadow: var(--shadow);
  }
  .kpi .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
  .kpi .val { font-size: 1.7rem; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .kpi .sub { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
  .grid-2 {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
    gap: 16px; margin-bottom: 20px;
  }
  .panel {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px;
    padding: 18px 20px; box-shadow: var(--shadow);
  }
  .panel h2 { margin: 0 0 14px; font-size: 1rem; font-weight: 600; display: flex; justify-content: space-between; align-items: center; }
  .bar-row { margin-bottom: 10px; }
  .bar-meta { display: flex; justify-content: space-between; font-size: 0.82rem; margin-bottom: 4px; }
  .bar-track { height: 9px; background: var(--card-2); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  .kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; }
  .kv { background: var(--card-2); border-radius: 8px; padding: 10px 12px; }
  .kv .k { font-size: 0.74rem; color: var(--muted); text-transform: uppercase; }
  .kv .v { font-size: 0.96rem; font-weight: 600; margin-top: 2px; font-variant-numeric: tabular-nums; word-break: break-all; }
  .controls {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px;
  }
  input[type="search"], select {
    background: var(--card-2); color: var(--text); border: 1px solid var(--border);
    padding: 8px 12px; border-radius: 8px; font-size: 0.86rem; outline: none;
  }
  input[type="search"] { flex: 1; min-width: 220px; }
  input[type="search"]:focus, select:focus { border-color: var(--accent); }
  .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th {
    background: var(--card-2); color: var(--muted); font-weight: 600; cursor: pointer;
    user-select: none; font-size: 0.78rem; text-transform: uppercase; letter-spacing: .04em;
  }
  th:hover { color: var(--text); }
  tr:hover td { background: rgba(6,182,212,0.06); }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 600;
  }
  .b-ok { background: rgba(16,185,129,0.16); color: #34d399; }
  .b-fail { background: rgba(239,68,68,0.16); color: #f87171; }
  .b-elite { background: rgba(16,185,129,0.16); color: #34d399; }
  .b-anon { background: rgba(245,158,11,0.16); color: #fbbf24; }
  .b-trans { background: rgba(239,68,68,0.16); color: #f87171; }
  .b-proto { background: rgba(6,182,212,0.14); color: #38bdf8; }
  .b-cap { background: rgba(148,163,184,0.14); color: var(--muted); margin-right: 4px; font-size: 0.7rem; }
  body.light .b-ok, body.light .b-elite { color: #047857; }
  body.light .b-fail, body.light .b-trans { color: #b91c1c; }
  body.light .b-anon { color: #b45309; }
  body.light .b-proto { color: #0369a1; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; }
  .pager { display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; margin-top: 12px; font-size: 0.84rem; color: var(--muted); }
  .muted { color: var(--muted); }
  .wrap-cell { white-space: normal; max-width: 280px; word-break: break-word; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="title">
      <h1>Proxy Tester Execution Report</h1>
      <div class="subtitle">
        Started {{.Summary.StartedAt.Format "2006-01-02 15:04:05 MST"}} · Duration {{.DurationSec}} · Timeout {{.Summary.TimeoutMs}}ms · Acceptance Window {{.Summary.MinLatencyMs}}–{{.Summary.MaxLatencyMs}}ms
      </div>
    </div>
    <div class="actions">
      <button class="btn primary" onclick="copyValid()">Copy Live Proxies</button>
      <button class="btn" onclick="exportCSV()">Export CSV</button>
      <button class="btn" onclick="toggleTheme()">Toggle Theme</button>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="label">Live Valid Proxies</div>
      <div class="val" style="color:var(--green)">{{.Summary.ValidCount}}</div>
      <div class="sub">{{fmt2 .Summary.SuccessRatePct}}% of {{.Summary.UniqueTested}} unique tested ({{.Summary.DuplicateInputs}} input dups, {{.Summary.InvalidLines}} invalid)</div>
    </div>
    <div class="kpi">
      <div class="label">Rejected / Dead</div>
      <div class="val" style="color:var(--red)">{{.Summary.RejectedCount}}</div>
      <div class="sub">Hard cutoff at {{.Summary.TimeoutMs}}ms</div>
    </div>
    <div class="kpi">
      <div class="label">Throughput &amp; Speed</div>
      <div class="val" style="color:var(--accent)">{{fmt1 .Summary.ThroughputPerSec}}/s</div>
      <div class="sub">Total {{.DurationSec}} · Peak concurrency {{.Summary.PeakConcurrency}}</div>
    </div>
    <div class="kpi">
      <div class="label">Latency (Min / P50 / P95)</div>
      <div class="val">{{fmt1 .Summary.LatencyStats.MinMs}} / {{fmt1 .Summary.LatencyStats.P50Ms}} / {{fmt1 .Summary.LatencyStats.P95Ms}} <span style="font-size:0.9rem;color:var(--muted)">ms</span></div>
      <div class="sub">Avg {{fmt1 .Summary.LatencyStats.AvgMs}}ms · P99 {{fmt1 .Summary.LatencyStats.P99Ms}}ms · Max {{fmt1 .Summary.LatencyStats.MaxMs}}ms</div>
    </div>
  </div>

  <div class="grid-2">
    <div class="panel">
      <h2>Latency Distribution (Valid Proxies)</h2>
      {{if .Summary.ValidCount}}
        {{range .HistBars}}
        <div class="bar-row">
          <div class="bar-meta"><span>{{.Label}}</span><span>{{.Count}} ({{fmt1 .Pct}}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:{{fmt1 .Pct}}%;background:{{.Color}}"></div></div>
        </div>
        {{end}}
      {{else}}
        <div class="muted">No working proxies passed validation.</div>
      {{end}}
    </div>

    <div class="panel">
      <h2>Protocol Breakdown</h2>
      {{if .ProtocolBars}}
        {{range .ProtocolBars}}
        <div class="bar-row">
          <div class="bar-meta"><span>{{.Label}}</span><span>{{.Count}} ({{fmt1 .Pct}}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:{{fmt1 .Pct}}%;background:{{.Color}}"></div></div>
        </div>
        {{end}}
      {{else}}
        <div class="muted">No active protocols recorded.</div>
      {{end}}
    </div>

    <div class="panel">
      <h2>Anonymity Classification</h2>
      {{if .AnonymityBars}}
        {{range .AnonymityBars}}
        <div class="bar-row">
          <div class="bar-meta"><span>{{.Label}}</span><span>{{.Count}} ({{fmt1 .Pct}}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:{{fmt1 .Pct}}%;background:{{.Color}}"></div></div>
        </div>
        {{end}}
      {{else}}
        <div class="muted">No anonymity telemetry recorded.</div>
      {{end}}
    </div>

    <div class="panel">
      <h2>Rejection Diagnostics</h2>
      {{if .HasFailures}}
        {{range .FailureBars}}
        <div class="bar-row">
          <div class="bar-meta"><span>{{.Label}}</span><span>{{.Count}} ({{fmt1 .Pct}}%)</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:{{fmt1 .Pct}}%;background:{{.Color}}"></div></div>
        </div>
        {{end}}
      {{else}}
        <div class="muted">Zero failures!</div>
      {{end}}
    </div>
  </div>

  {{if .HasGeo}}
  <div class="panel" style="margin-bottom:20px;">
    <h2>Top Exit Countries</h2>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;">
      {{range .CountryBars}}
      <div class="bar-row" style="margin:0;">
        <div class="bar-meta"><span>{{.Label}}</span><span>{{.Count}} ({{fmt1 .Pct}}%)</span></div>
        <div class="bar-track"><div class="bar-fill" style="width:{{fmt1 .Pct}}%;background:{{.Color}}"></div></div>
      </div>
      {{end}}
    </div>
  </div>
  {{end}}

  <div class="grid-2">
    <div class="panel">
      <h2>System Auto-Scaling Profile</h2>
      <div class="kv-grid">
        <div class="kv"><div class="k">OS / Arch</div><div class="v">{{.Summary.System.OS}} / {{.Summary.System.Arch}}</div></div>
        <div class="kv"><div class="k">CPU Cores</div><div class="v">{{.Summary.System.NumCPU}}</div></div>
        <div class="kv"><div class="k">System RAM</div><div class="v">{{.RAMFormatted}}</div></div>
        <div class="kv"><div class="k">FD Limit (Raised)</div><div class="v">{{.Summary.System.RaisedNoFile}}</div></div>
        <div class="kv"><div class="k">Ephemeral Ports</div><div class="v">{{.Summary.System.EphemeralPortStart}}–{{.Summary.System.EphemeralPortEnd}} ({{.Summary.System.EphemeralPortsAvail}})</div></div>
        <div class="kv"><div class="k">Concurrency Mode</div><div class="v">{{if .Summary.System.AutoScaled}}Auto ({{.Summary.System.RecommendedInitial}}→{{.Summary.System.RecommendedMax}}){{else}}Fixed ({{.Summary.System.EffectiveConcurrency}}){{end}}</div></div>
        <div class="kv"><div class="k">Client Public IP</div><div class="v mono">{{if .Summary.RealPublicIP}}{{.Summary.RealPublicIP}}{{else}}Unknown{{end}}</div></div>
        <div class="kv"><div class="k">TXT Output</div><div class="v mono">{{.Summary.OutputTXT}}</div></div>
      </div>
    </div>

    <div class="panel">
      <h2>Calibrated Proxy Judges</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Judge URL</th><th>Status</th><th>Resolved IP</th><th>Direct RTT</th><th>Baseline Headers</th></tr></thead>
          <tbody>
          {{range .Summary.Judges}}
            <tr>
              <td class="mono">{{.URL}}</td>
              <td>{{if .Healthy}}<span class="badge b-ok">Healthy</span>{{else}}<span class="badge b-fail">Failed</span>{{end}}</td>
              <td class="mono">{{if .ResolvedIPStr}}{{.ResolvedIPStr}}{{else}}-{{end}}</td>
              <td>{{fmt1 .DirectLatencyMs}} ms</td>
              <td class="wrap-cell muted">{{if .BaselineHeaders}}{{join .BaselineHeaders}}{{else}}{{if .Error}}{{.Error}}{{else}}Clean{{end}}{{end}}</td>
            </tr>
          {{end}}
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="panel">
    <h2>
      <span>Tested Proxies Explorer</span>
      <span class="muted" style="font-size:0.82rem;font-weight:400;">Showing {{.IncludedRows}} rows{{if .TruncatedDead}} ({{.TruncatedDead}} older dead rows omitted from HTML table for browser speed){{end}}</span>
    </h2>
    <div class="controls">
      <input type="search" id="q" placeholder="Filter by IP, URI, exit IP, country, ISP, error, header..." oninput="applyFilters()" />
      <select id="fStatus" onchange="applyFilters()">
        <option value="all">All Statuses</option>
        <option value="ok" selected>Working Only</option>
        <option value="fail">Rejected Only</option>
      </select>
      <select id="fProto" onchange="applyFilters()">
        <option value="all">All Protocols</option>
        <option value="http">http</option>
        <option value="https">https (TLS)</option>
        <option value="https-connect">https-connect</option>
        <option value="socks5">socks5</option>
        <option value="socks4">socks4</option>
      </select>
      <select id="fAnon" onchange="applyFilters()">
        <option value="all">All Anonymity</option>
        <option value="elite">elite</option>
        <option value="anonymous">anonymous</option>
        <option value="transparent">transparent</option>
        <option value="unknown">unknown</option>
      </select>
      <select id="pageSize" onchange="applyFilters()">
        <option value="50">50 / page</option>
        <option value="100" selected>100 / page</option>
        <option value="250">250 / page</option>
        <option value="500">500 / page</option>
      </select>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th onclick="sortBy('ok')">Status</th>
            <th onclick="sortBy('u')">Proxy URI</th>
            <th onclick="sortBy('pr')">Protocol</th>
            <th>Capabilities</th>
            <th onclick="sortBy('an')">Anonymity</th>
            <th onclick="sortBy('ms')">Total (ms)</th>
            <th onclick="sortBy('tcp')">TCP (ms)</th>
            <th onclick="sortBy('hs')">Handshake (ms)</th>
            <th onclick="sortBy('ttfb')">TTFB (ms)</th>
            <th onclick="sortBy('ip')">Exit IP</th>
            <th onclick="sortBy('cc')">Country / ISP</th>
            <th>Diagnostics / Leaks</th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
    <div class="pager">
      <div id="pagerInfo"></div>
      <div style="display:flex;gap:8px;">
        <button class="btn" onclick="prevPage()">Prev</button>
        <button class="btn" onclick="nextPage()">Next</button>
      </div>
    </div>
  </div>
</div>

<script>
const ROWS = {{.RowsJSON}};
let filtered = [];
let page = 1;
let sortKey = 'ms';
let sortAsc = true;

function esc(s) {
  if (s === null || s === undefined) return '';
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function applyFilters() {
  const q = document.getElementById('q').value.trim().toLowerCase();
  const st = document.getElementById('fStatus').value;
  const pr = document.getElementById('fProto').value;
  const an = document.getElementById('fAnon').value;

  filtered = ROWS.filter(r => {
    if (st === 'ok' && !r.ok) return false;
    if (st === 'fail' && r.ok) return false;
    if (pr !== 'all' && r.pr !== pr) return false;
    if (an !== 'all' && r.an !== an) return false;
    if (q) {
      const hay = (r.u + ' ' + r.in + ' ' + (r.ip||'') + ' ' + (r.cc||'') + ' ' + (r.cn||'') + ' ' + (r.isp||'') + ' ' + (r.fr||'') + ' ' + (r.err||'') + ' ' + (r.lk||[]).join(' ')).toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  sortRows();
  page = 1;
  renderTable();
}

function sortBy(key) {
  if (sortKey === key) { sortAsc = !sortAsc; } else { sortKey = key; sortAsc = true; }
  sortRows();
  renderTable();
}

function sortRows() {
  filtered.sort((a, b) => {
    let va = a[sortKey], vb = b[sortKey];
    if (va === undefined || va === null) va = '';
    if (vb === undefined || vb === null) vb = '';
    if (typeof va === 'number' && typeof vb === 'number') {
      return sortAsc ? va - vb : vb - va;
    }
    return sortAsc ? String(va).localeCompare(String(vb)) : String(vb).localeCompare(String(va));
  });
}

function renderTable() {
  const ps = parseInt(document.getElementById('pageSize').value, 10) || 100;
  const totalPages = Math.max(1, Math.ceil(filtered.length / ps));
  if (page > totalPages) page = totalPages;
  const start = (page - 1) * ps;
  const slice = filtered.slice(start, start + ps);

  const tbody = document.getElementById('tbody');
  if (slice.length === 0) {
    tbody.innerHTML = '<tr><td colspan="12" class="muted" style="text-align:center;padding:20px;">No proxies match current filters.</td></tr>';
  } else {
    tbody.innerHTML = slice.map(r => {
      const statusBadge = r.ok ? '<span class="badge b-ok">LIVE</span>' : '<span class="badge b-fail">DEAD</span>';
      let anonClass = 'b-cap';
      if (r.an === 'elite') anonClass = 'b-elite';
      else if (r.an === 'anonymous') anonClass = 'b-anon';
      else if (r.an === 'transparent') anonClass = 'b-trans';
      const caps = (r.cp || []).map(c => '<span class="badge b-cap">' + esc(c) + '</span>').join('');
      const geo = r.cc ? (esc(r.cc) + (r.isp ? ' · ' + esc(r.isp) : '')) : '-';
      let diag = '-';
      if (!r.ok) {
        diag = '<strong>' + esc(r.fr || 'error') + '</strong>' + (r.err ? ': ' + esc(r.err) : '');
      } else if (r.lk && r.lk.length) {
        diag = 'Leaked: ' + esc(r.lk.join('; '));
      } else if (r.au) {
        diag = 'Auth verified';
      }
      return '<tr>' +
        '<td>' + statusBadge + '</td>' +
        '<td class="mono">' + esc(r.ok ? r.u : r.in) + '</td>' +
        '<td><span class="badge b-proto">' + esc(r.pr || '-') + '</span></td>' +
        '<td>' + (caps || '-') + '</td>' +
        '<td><span class="badge ' + anonClass + '">' + esc(r.an || 'unknown') + '</span></td>' +
        '<td class="mono">' + (r.ms ? r.ms.toFixed(1) : '-') + '</td>' +
        '<td class="mono">' + (r.tcp ? r.tcp.toFixed(1) : '-') + '</td>' +
        '<td class="mono">' + (r.hs ? r.hs.toFixed(1) : '-') + '</td>' +
        '<td class="mono">' + (r.ttfb ? r.ttfb.toFixed(1) : '-') + '</td>' +
        '<td class="mono">' + esc(r.ip || '-') + '</td>' +
        '<td class="wrap-cell">' + geo + '</td>' +
        '<td class="wrap-cell muted">' + diag + '</td>' +
      '</tr>';
    }).join('');
  }

  document.getElementById('pagerInfo').textContent =
    'Showing ' + (filtered.length ? start + 1 : 0) + '–' + Math.min(start + ps, filtered.length) + ' of ' + filtered.length + ' matching (Page ' + page + '/' + totalPages + ')';
}

function prevPage() { if (page > 1) { page--; renderTable(); } }
function nextPage() {
  const ps = parseInt(document.getElementById('pageSize').value, 10) || 100;
  const totalPages = Math.max(1, Math.ceil(filtered.length / ps));
  if (page < totalPages) { page++; renderTable(); }
}

function copyValid() {
  const valid = ROWS.filter(r => r.ok).map(r => r.u).join('\n');
  if (!valid) { alert('No live proxies to copy.'); return; }
  navigator.clipboard.writeText(valid).then(() => alert('Copied ' + valid.split('\n').length + ' live proxies!'));
}

function exportCSV() {
  const hdr = ['status','uri','protocol','anonymity','latency_ms','tcp_ms','handshake_ms','ttfb_ms','exit_ip','country','isp','failure_reason','detail'];
  const lines = [hdr.join(',')];
  filtered.forEach(r => {
    const row = [r.ok ? 'LIVE' : 'DEAD', r.ok ? r.u : r.in, r.pr, r.an, r.ms, r.tcp, r.hs, r.ttfb, r.ip||'', r.cc||'', r.isp||'', r.fr||'', r.err||'']
      .map(v => '"' + String(v).replace(/"/g, '""') + '"');
    lines.push(row.join(','));
  });
  const blob = new Blob([lines.join('\n')], {type: 'text/csv;charset=utf-8;'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'proxy_report.csv';
  a.click();
}

function toggleTheme() { document.body.classList.toggle('light'); }

// If there are zero valid proxies, switch default filter to All Statuses automatically
if (!ROWS.some(r => r.ok)) {
  document.getElementById('fStatus').value = 'all';
}
applyFilters();
</script>
</body>
</html>
`
