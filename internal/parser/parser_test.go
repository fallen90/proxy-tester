package parser

import (
	"context"
	"strings"
	"testing"

	"proxy-tester/internal/types"
)

func TestParseLine(t *testing.T) {
	tests := []struct {
		name      string
		line      string
		defScheme types.Protocol
		wantErr   bool
		wantProto types.Protocol
		wantHost  string
		wantPort  string
		wantUser  string
		wantPass  string
		wantAuth  bool
		wantAddr  string
	}{
		{
			name:      "bare ip:port",
			line:      "1.2.3.4:8080",
			defScheme: types.ProtoAuto,
			wantProto: types.ProtoAuto,
			wantHost:  "1.2.3.4",
			wantPort:  "8080",
			wantAddr:  "1.2.3.4:8080",
		},
		{
			name:      "inline auth user:pass@host:port",
			line:      "alice:secret@10.0.0.1:3128",
			defScheme: types.ProtoAuto,
			wantProto: types.ProtoAuto,
			wantHost:  "10.0.0.1",
			wantPort:  "3128",
			wantUser:  "alice",
			wantPass:  "secret",
			wantAuth:  true,
			wantAddr:  "10.0.0.1:3128",
		},
		{
			name:      "socks5 with scheme and special chars in pass",
			line:      "socks5://user:p@ss:123+x@proxy.example.com:1080",
			defScheme: types.ProtoAuto,
			wantProto: types.ProtoSOCKS5,
			wantHost:  "proxy.example.com",
			wantPort:  "1080",
			wantUser:  "user",
			wantPass:  "p@ss:123+x",
			wantAuth:  true,
			wantAddr:  "proxy.example.com:1080",
		},
		{
			name:      "host:port:user:pass format",
			line:      "45.12.34.56:9000:u1:p1:extra",
			defScheme: types.ProtoHTTP,
			wantProto: types.ProtoHTTP,
			wantHost:  "45.12.34.56",
			wantPort:  "9000",
			wantUser:  "u1",
			wantPass:  "p1:extra",
			wantAuth:  true,
			wantAddr:  "45.12.34.56:9000",
		},
		{
			name:      "ipv6 with scheme and auth",
			line:      "https://bob:pw@[2001:db8::1]:8443",
			defScheme: types.ProtoAuto,
			wantProto: types.ProtoHTTPS,
			wantHost:  "2001:db8::1",
			wantPort:  "8443",
			wantUser:  "bob",
			wantPass:  "pw",
			wantAuth:  true,
			wantAddr:  "[2001:db8::1]:8443",
		},
		{
			name:      "percent encoded creds preserving plus",
			line:      "http://user%40dom:a%2Bb+c@1.1.1.1:8080/",
			defScheme: types.ProtoAuto,
			wantProto: types.ProtoHTTP,
			wantHost:  "1.1.1.1",
			wantPort:  "8080",
			wantUser:  "user@dom",
			wantPass:  "a+b+c",
			wantAuth:  true,
			wantAddr:  "1.1.1.1:8080",
		},
		{
			name:      "trailing comment stripped",
			line:      "socks4://9.9.9.9:1080 # US elite",
			defScheme: types.ProtoAuto,
			wantProto: types.ProtoSOCKS4,
			wantHost:  "9.9.9.9",
			wantPort:  "1080",
			wantAddr:  "9.9.9.9:1080",
		},
		{
			name:    "invalid port",
			line:    "1.2.3.4:99999",
			wantErr: true,
		},
		{
			name:    "comment line",
			line:    "# 1.2.3.4:8080",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseLine(tc.line, 1, tc.defScheme)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Scheme != tc.wantProto || got.Host != tc.wantHost || got.Port != tc.wantPort ||
				got.Username != tc.wantUser || got.Password != tc.wantPass || got.HasAuth != tc.wantAuth ||
				got.Addr != tc.wantAddr {
				t.Fatalf("mismatch:\ngot:  %+v\nwant: proto=%s host=%s port=%s user=%s pass=%s auth=%v addr=%s",
					got, tc.wantProto, tc.wantHost, tc.wantPort, tc.wantUser, tc.wantPass, tc.wantAuth, tc.wantAddr)
			}
		})
	}
}

func TestStreamReaderDedup(t *testing.T) {
	input := `
# comment
1.2.3.4:8080
1.2.3.4:8080
http://1.2.3.4:8080
user:pass@1.2.3.4:8080
1.2.3.4:8080:user:pass
badline
`
	ch := make(chan types.ProxySpec, 16)
	stats, err := StreamReader(context.Background(), strings.NewReader(input), types.ProtoAuto, ch)
	close(ch)
	if err != nil {
		t.Fatalf("StreamReader error: %v", err)
	}
	if stats.TotalLines != 6 {
		t.Fatalf("TotalLines = %d, want 6", stats.TotalLines)
	}
	if stats.InvalidLines != 1 {
		t.Fatalf("InvalidLines = %d, want 1", stats.InvalidLines)
	}
	if stats.DuplicateLines != 2 {
		t.Fatalf("DuplicateLines = %d, want 2", stats.DuplicateLines)
	}
	if stats.UniqueQueued != 3 {
		t.Fatalf("UniqueQueued = %d, want 3", stats.UniqueQueued)
	}
}
