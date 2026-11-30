package panel

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fearless743/fboard-node/internal/config"
)

var benchClient *Client

// BenchmarkNewClientSharedTransport measures the optimized path: clients for
// the same panel URL reuse one transport and its idle pool. Only the Client
// and http.Client wrappers are allocated per instance.
func BenchmarkNewClientSharedTransport(b *testing.B) {
	cfg := config.PanelConfig{URL: "http://bench.example", Token: "t", MachineID: 1}
	transportFor("http://bench.example") // warm the cache
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchClient = NewClient(cfg)
	}
}

// BenchmarkNewClientOwnTransport measures the old path: every client builds
// its own http.Transport (and therefore its own connection pool). The sink
// assignment keeps the result from being optimized away by the compiler.
func BenchmarkNewClientOwnTransport(b *testing.B) {
	cfg := config.PanelConfig{URL: "http://bench.example", Token: "t", MachineID: 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		baseURL := strings.TrimRight(cfg.URL, "/")
		benchClient = &Client{
			baseURL:   baseURL,
			token:     cfg.Token,
			machineID: cfg.MachineID,
			httpClient: &http.Client{
				Timeout: 30 * time.Second,
				Transport: &http.Transport{
					MaxIdleConns:        20,
					MaxIdleConnsPerHost: 20,
					IdleConnTimeout:     90 * time.Second,
				},
			},
		}
	}
}
