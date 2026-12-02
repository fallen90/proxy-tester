package judge

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"proxy-tester/internal/types"
)

func TestJudgePoolAndAnonymity(t *testing.T) {
	srv := httptest.NewServer(NewHandler())
	defer srv.Close()

	pool, err := NewPool(context.Background(), Options{
		HTTPJudges:         []string{srv.URL + "/azenv.php", srv.URL + "/get"},
		CheckAnonymity:     true,
		CalibrationTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool error: %v", err)
	}
	if pool.RealIP() == "" {
		t.Fatalf("expected RealIP to be populated")
	}

	tgt := pool.PickHTTP("")
	if tgt == nil || !tgt.Healthy {
		t.Fatalf("expected healthy judge target, got %+v", tgt)
	}

	// Simulate Elite response (no proxy headers)
	anon, leaked := pool.EvaluateAnonymity(tgt, ParsedResponse{
		ExitIP:  "203.0.113.5",
		Headers: map[string]string{"host": tgt.HostHeader, "user-agent": ProbeUserAgent},
	})
	if anon != types.AnonElite || len(leaked) != 0 {
		t.Fatalf("expected elite with no leaks, got %s %v", anon, leaked)
	}

	// Simulate Anonymous response (Via header, real IP hidden)
	anon, leaked = pool.EvaluateAnonymity(tgt, ParsedResponse{
		ExitIP:  "203.0.113.5",
		Headers: map[string]string{"via": "1.1 squid", "host": tgt.HostHeader},
	})
	if anon != types.AnonAnonymous || len(leaked) != 1 {
		t.Fatalf("expected anonymous with 1 leak, got %s %v", anon, leaked)
	}

	// Simulate Transparent response (X-Forwarded-For leaks realIP)
	anon, leaked = pool.EvaluateAnonymity(tgt, ParsedResponse{
		ExitIP:  "203.0.113.5",
		Headers: map[string]string{"x-forwarded-for": pool.RealIP(), "via": "1.1 tinyproxy"},
	})
	if anon != types.AnonTransparent || len(leaked) != 2 {
		t.Fatalf("expected transparent with 2 leaks, got %s %v", anon, leaked)
	}

	// Verify captive portal / fake HTML is rejected
	if _, ok := ParseResponse(tgt, 200, []byte("<html><body>Please login to WiFi</body></html>")); ok {
		t.Fatalf("expected fake HTML response to be rejected")
	}
}
