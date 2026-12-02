package geoip

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"time"

	"proxy-tester/internal/types"
)

type batchRespItem struct {
	Status      string `json:"status"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	AS          string `json:"as"`
	Query       string `json:"query"`
}

// EnrichResults populates GeoInfo for unique public exit IPs of working proxies
// using batched 100-IP requests after testing finishes (never slows down probing).
func EnrichResults(ctx context.Context, results []types.ProbeResult) {
	uniqueIPs := make([]string, 0, 256)
	seen := make(map[string]struct{}, 256)

	for i := range results {
		if !results[i].Working || results[i].ExitIP == "" {
			continue
		}
		ip := net.ParseIP(results[i].ExitIP)
		if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() {
			continue
		}
		ipStr := ip.String()
		if _, ok := seen[ipStr]; !ok {
			seen[ipStr] = struct{}{}
			uniqueIPs = append(uniqueIPs, ipStr)
		}
	}

	if len(uniqueIPs) == 0 {
		return
	}

	// Cap at 1,000 unique exit IPs per run to avoid hitting ip-api batch rate limits.
	if len(uniqueIPs) > 1000 {
		uniqueIPs = uniqueIPs[:1000]
	}

	client := &http.Client{Timeout: 2500 * time.Millisecond}
	geoMap := make(map[string]*types.GeoInfo, len(uniqueIPs))

	for start := 0; start < len(uniqueIPs); start += 100 {
		end := start + 100
		if end > len(uniqueIPs) {
			end = len(uniqueIPs)
		}
		chunk := uniqueIPs[start:end]
		payload, err := json.Marshal(chunk)
		if err != nil {
			continue
		}
		reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost,
			"http://ip-api.com/batch?fields=status,country,countryCode,city,isp,as,query",
			bytes.NewReader(payload))
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			break // Likely offline or blocked; exit cleanly without delaying report
		}

		var items []batchRespItem
		if resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(resp.Body).Decode(&items)
		}
		resp.Body.Close()
		cancel()

		if resp.StatusCode == 429 {
			break
		}
		for _, item := range items {
			if item.Status == "success" && item.Query != "" {
				geoMap[item.Query] = &types.GeoInfo{
					Country:     item.Country,
					CountryCode: item.CountryCode,
					City:        item.City,
					ISP:         item.ISP,
					ASN:         item.AS,
				}
			}
		}
	}

	for i := range results {
		if results[i].ExitIP != "" {
			if g, ok := geoMap[results[i].ExitIP]; ok {
				results[i].Geo = g
			}
		}
	}
}
