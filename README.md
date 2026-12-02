# proxy-tester

Ultra-fast, pure-Go proxy tester supporting **HTTP**, **HTTPS (TLS-to-proxy & `CONNECT` tunnels)**, **SOCKS4/4a**, and **SOCKS5**, inline authentication, automatic protocol detection, anonymity classification (`elite`, `anonymous`, `transparent`), adaptive system-aware concurrency auto-scaling, deduplicated speed-sorted `.txt` output, and a self-contained interactive `.html` report.

## Features & Speed Optimizations

- **100% Pure Go (`stdlib` only, zero Cgo)**: Uses Go's runtime netpoller (`kqueue` on macOS, `epoll` on Linux, `IOCP` on Windows) with bare-metal wire protocol engines over `*net.TCPConn` (bypassing `net/http.Client`/`Transport` allocation overhead).
- **Socket & Kernel Tuning**:
  - `TCP_NODELAY` enabled at dial time (`net.Dialer.Control`) to eliminate Nagle latency on SOCKS/HTTP handshake packets.
  - `SO_LINGER=0` fast-close (`--fast-close`, default `true`) to send TCP RST on teardown and prevent `TIME_WAIT` ephemeral port exhaustion under massive concurrency.
  - `sync.Pool` 8KB reusable buffers + pre-computed HTTP request payloads + bounded response reading (returns immediately once `Content-Length` or `0\r\n\r\n` chunk terminator arrives).
  - Shared `tls.LRUClientSessionCache` for abbreviated TLS resumptions on HTTPS checks.
- **Pre-Resolved DNS & Multi-Judge Pool**:
  - Calibrates judges at startup in parallel, resolves IPv4 once (eliminating proxy-side DNS lookups on SOCKS4/SOCKS5), captures direct public IP and judge baseline headers (eliminating false positives from CDN reverse-proxy headers), and rotates across healthy judges with a circuit breaker.
- **Fast Multi-Protocol Auto-Detection**:
  - Bare `ip:port` / `user:pass@ip:port` lines first run a single-socket TCP reachability check (dropping dead IPs with 1 socket), then race `HTTP`, `HTTPS CONNECT`, `SOCKS5`, `SOCKS4`, and `HTTPS TLS` in parallel under one strict deadline with smart companion-pair cancellation.
- **System-Aware Adaptive Concurrency (`-c 0`)**:
  - Inspects `RLIMIT_NOFILE` (raising soft limit up to OS max where allowed), `kern.maxfilesperproc`/Linux `/proc`, ephemeral port range, CPU cores, and system RAM, then runs an AIMD concurrency controller that scales toward system capacity while backing off immediately if kernel socket pressure occurs.
- **Strict Timeout, Anonymity & Latency Filtering**:
  - Hard per-proxy deadline (`-t 4s` default) bound directly to `context` + socket `SetDeadline`.
  - Filters out `transparent` proxies by default (pass `--allow-transparent` to include them).
  - Configurable acceptance window `--min-latency` .. `--max-latency` (default `0ms..4s`).
- **Full Reporting**:
  - **`.txt`**: Deduplicated valid proxies (`< 4s` and within latency bounds), ordered fastest to slowest.
  - **`.html`**: Self-contained interactive report with KPIs, latency percentiles (`P50/P90/P95/P99`), latency histogram, protocol/anonymity/rejection/country charts, calibrated judge status, searchable/sortable/paginated proxy explorer, 1-click Copy, and CSV export.
  - **`.json`**: Optional full structured JSON report (`--json`).
- **Built-in Proxy Judge Server (`proxy-tester judge`)**:
  - Run your own low-latency AZENV + JSON + `204` HTTP/HTTPS judge anywhere (`proxy-tester judge --listen :8080 [--tls]`).

## Supported Input Formats

Reads line-by-line (supports `-` for stdin, skips `#`/`//`/`;` comments and trailing metadata):

- `1.2.3.4:8080`
- `user:pass@1.2.3.4:8080`
- `1.2.3.4:8080:user:pass`
- `http://1.2.3.4:8080`
- `https://user:pass@1.2.3.4:8443`
- `socks4://userid@1.2.3.4:1080`
- `socks5://user:pass@1.2.3.4:1080`
- `socks://1.2.3.4:1080`
- `[2001:db8::1]:1080` / `socks5://user:pass@[2001:db8::1]:1080`

## Build & Usage

```bash
go build -ldflags="-s -w" -o proxy-tester ./cmd/proxy-tester

# Default run (auto-scales concurrency, 4s max timeout, writes valid_proxies.txt & proxy_report.html)
./proxy-tester proxies.txt

# Custom timeout, latency bounds, concurrency, and outputs
./proxy-tester -i proxies.txt \
  -o fast_valid.txt \
  --html report.html \
  --json report.json \
  -t 4s \
  --max-latency 1500ms \
  --min-latency 5ms \
  -c 0

# Self-host an ultra-fast built-in proxy judge
./proxy-tester judge --listen :8080
```
