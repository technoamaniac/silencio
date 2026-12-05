package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
)

// BenchmarkRequest times one request through the proxy, on a reused connection and on a new one with its TLS handshake, against asking the upstream directly, without gzip so the test upstream's compressing isn't timed.
func BenchmarkRequest(b *testing.B) {
	setup := startProxyWith(b, func(cfg *Config) { cfg.Recorder = nil })
	ctx := b.Context()
	go func() {
		for {
			select {
			case <-setup.upstreamGot:
			case <-ctx.Done():
				return
			}
		}
	}()

	direct := setup.upstream.Client()
	direct.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, setup.upstream.Listener.Addr().String())
	}

	benchmarks := []struct {
		name   string
		client func() *http.Client
	}{
		{name: "reused connection", client: func() *http.Client { return setup.client(setup.roots, true) }},
		{name: "new connection", client: func() *http.Client {
			client := setup.client(setup.roots, true)
			client.Transport.(*http.Transport).DisableKeepAlives = true

			return client
		}},
		{name: "upstream directly", client: func() *http.Client { return direct }},
	}
	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			client := bm.client()
			client.Transport.(*http.Transport).DisableCompression = true
			for b.Loop() {
				resp, err := client.Get("https://example.com/video")
				if err != nil {
					b.Fatal(err)
				}

				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	}
}
