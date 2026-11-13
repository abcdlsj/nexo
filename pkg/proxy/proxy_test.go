package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestPortalConfigYAML(t *testing.T) {
	t.Parallel()
	raw := []byte("upstream: http://127.0.0.1:8080\nportal:\n  name: Studio\n  description: Publishing\n  icon: auto\n  kind: website\n  group: workspace\n  order: 10\n")
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Portal == nil || cfg.Portal.Name != "Studio" || cfg.Portal.Kind != "website" || cfg.Portal.Order != 10 {
		t.Fatalf("portal config not decoded: %+v", cfg.Portal)
	}
	encoded, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	var roundTrip Config
	if err := yaml.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if roundTrip.Portal == nil || roundTrip.Portal.Name != cfg.Portal.Name || roundTrip.Portal.Order != cfg.Portal.Order {
		t.Fatalf("portal config changed after round trip: %+v", roundTrip.Portal)
	}
}

func TestCheckTarget(t *testing.T) {
	t.Parallel()
	valid, _ := url.Parse("https://upstream.example/path")
	if err := CheckTarget(valid); err != nil {
		t.Fatalf("valid target rejected: %v", err)
	}
	for _, raw := range []string{"file:///etc/passwd", "https://user:pass@example.com", "/relative"} {
		target, _ := url.Parse(raw)
		if err := CheckTarget(target); err == nil {
			t.Errorf("unsafe target accepted: %s", raw)
		}
	}
}

func TestCacheHeaders(t *testing.T) {
	t.Parallel()
	request := &http.Request{URL: &url.URL{Path: "/account.js"}, Header: make(http.Header)}
	response := &http.Response{Request: request, Header: make(http.Header)}
	response.Header.Set("Set-Cookie", "session=secret")
	setCacheHeaders(response)
	if got := response.Header.Get("Cache-Control"); got != noCache {
		t.Fatalf("cookie response cache policy = %q", got)
	}

	response = &http.Response{Request: request, Header: make(http.Header)}
	response.Header.Set("Cache-Control", "private, max-age=60")
	setCacheHeaders(response)
	if got := response.Header.Get("Cache-Control"); got != "private, max-age=60" {
		t.Fatalf("upstream cache policy overwritten: %q", got)
	}
}

func TestParseDurationSetting(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		fallback time.Duration
		want     time.Duration
	}{
		{name: "empty uses fallback", raw: "", fallback: 30 * time.Second, want: 30 * time.Second},
		{name: "explicit zero", raw: "0", fallback: 30 * time.Second, want: 0},
		{name: "duration string", raw: "5m", fallback: 30 * time.Second, want: 5 * time.Minute},
		{name: "invalid falls back", raw: "soon", fallback: 30 * time.Second, want: 30 * time.Second},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ParseDuration(tc.raw, tc.fallback); got != tc.want {
				t.Fatalf("ParseDuration(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestParseByteSizeSetting(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		fallback int64
		want     int64
	}{
		{name: "empty uses fallback", raw: "", fallback: 10 << 20, want: 10 << 20},
		{name: "megabytes", raw: "100MB", fallback: 10 << 20, want: 100 << 20},
		{name: "lowercase", raw: "100mb", fallback: 10 << 20, want: 100 << 20},
		{name: "gigabytes", raw: "2GB", fallback: 10 << 20, want: 2 << 30},
		{name: "kilobytes", raw: "512KB", fallback: 10 << 20, want: 512 << 10},
		{name: "raw bytes", raw: "1048576", fallback: 10 << 20, want: 1 << 20},
		{name: "fractional", raw: "1.5MB", fallback: 10 << 20, want: 1572864},
		{name: "invalid falls back", raw: "lots", fallback: 10 << 20, want: 10 << 20},
		{name: "zero falls back", raw: "0MB", fallback: 10 << 20, want: 10 << 20},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ParseByteSize(tc.raw, tc.fallback); got != tc.want {
				t.Fatalf("ParseByteSize(%q) = %d, want %d", tc.raw, got, tc.want)
			}
		})
	}
}

func TestResponseHeaderTimeout(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		raw    string
		global string
		want   time.Duration
	}{
		{name: "default", raw: "", global: "", want: 30 * time.Second},
		{name: "route disabled", raw: "0", global: "", want: 0},
		{name: "long first byte", raw: "5m", global: "", want: 5 * time.Minute},
		{name: "global default", raw: "", global: "5m", want: 5 * time.Minute},
		{name: "route overrides global", raw: "10s", global: "5m", want: 10 * time.Second},
		{name: "global disabled", raw: "", global: "0", want: 0},
		{name: "invalid global falls back", raw: "", global: "soon", want: 30 * time.Second},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{Upstream: "http://127.0.0.1:1", ResponseHeaderTimeout: tc.raw}
			h := New(cfg, "example.test", tc.global)
			if h == nil {
				t.Fatal("New returned nil handler")
			}
			st, ok := h.proxy.Transport.(streamTransport)
			if !ok {
				t.Fatalf("unexpected transport type %T", h.proxy.Transport)
			}
			tr, ok := st.plain.(*http.Transport)
			if !ok {
				t.Fatalf("unexpected plain transport %T", st.plain)
			}
			if tr.ResponseHeaderTimeout != tc.want {
				t.Fatalf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, tc.want)
			}
			// A stream is never cut for being slow to answer.
			sr, _ := st.stream.(*http.Transport)
			if sr == nil || sr.ResponseHeaderTimeout != 0 {
				t.Fatalf("stream transport = %+v, want no header timeout", sr)
			}
		})
	}
}

func TestCacheDisabledPassesHeadersThrough(t *testing.T) {
	t.Parallel()
	cache := false
	cfg := &Config{Upstream: "http://127.0.0.1:1", Cache: &cache}
	h := New(cfg, "example.test", "")
	if h == nil {
		t.Fatal("New returned nil handler")
	}

	req := &http.Request{URL: &url.URL{Path: "/account.js"}, Header: make(http.Header)}
	response := &http.Response{StatusCode: http.StatusOK, Request: req, Header: make(http.Header)}
	if err := h.proxy.ModifyResponse(response); err != nil {
		t.Fatal(err)
	}
	if got := response.Header.Get("Cache-Control"); got != "" {
		t.Fatalf("cache: false injected Cache-Control %q", got)
	}
}

func TestCacheEnabledInjectsHeaders(t *testing.T) {
	t.Parallel()
	h := New(&Config{Upstream: "http://127.0.0.1:1"}, "example.test", "")
	if h == nil {
		t.Fatal("New returned nil handler")
	}

	req := &http.Request{URL: &url.URL{Path: "/"}, Header: make(http.Header)}
	response := &http.Response{StatusCode: http.StatusOK, Request: req, Header: make(http.Header)}
	response.Header.Set("Content-Type", "text/html; charset=utf-8")
	if err := h.proxy.ModifyResponse(response); err != nil {
		t.Fatal(err)
	}
	if got := response.Header.Get("Cache-Control"); got != noCache {
		t.Fatalf("cache enabled Cache-Control = %q, want %q", got, noCache)
	}
}

func TestShouldRetryUpstream(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		method string
		err    error
		want   bool
	}{
		{name: "get with transport error", method: http.MethodGet, err: errors.New("dial tcp: connection refused"), want: true},
		{name: "head with transport error", method: http.MethodHead, err: errors.New("dial tcp: connection refused"), want: true},
		{name: "options with transport error", method: http.MethodOptions, err: errors.New("dial tcp: connection refused"), want: true},
		{name: "post never retries", method: http.MethodPost, err: errors.New("dial tcp: connection refused"), want: false},
		{name: "canceled never retries", method: http.MethodGet, err: context.Canceled, want: false},
		{name: "deadline never retries", method: http.MethodGet, err: context.DeadlineExceeded, want: false},
		{name: "nil error never retries", method: http.MethodGet, err: nil, want: false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := http.NewRequestWithContext(context.Background(), tc.method, "http://example.test/", nil)
			if err != nil {
				t.Fatalf("failed to build request: %v", err)
			}
			if got := shouldRetryUpstream(req, tc.err); got != tc.want {
				t.Fatalf("shouldRetryUpstream(%s, %v) = %v, want %v", tc.method, tc.err, got, tc.want)
			}
		})
	}
}

func TestConfigChanged(t *testing.T) {
	t.Parallel()
	cfg := &Config{Upstream: "http://127.0.0.1:1"}
	h := New(cfg, "example.test", "")
	if h == nil {
		t.Fatal("New returned nil handler")
	}
	if h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1"}, "") {
		t.Fatal("identical config reported as changed")
	}
	if !h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1", WriteTimeout: "5m"}, "") {
		t.Fatal("write_timeout change not detected")
	}
	if !h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1", ResponseHeaderTimeout: "0"}, "") {
		t.Fatal("response_header_timeout change not detected")
	}
	if !h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1"}, "5m") {
		t.Fatal("global response_header_timeout change not detected")
	}
	cache := false
	if !h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1", Cache: &cache}, "") {
		t.Fatal("cache change not detected")
	}
	if !h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1", Retry: true}, "") {
		t.Fatal("retry change not detected")
	}

	explicit := &Config{Upstream: "http://127.0.0.1:1", ResponseHeaderTimeout: "5m"}
	h = New(explicit, "example.test", "10m")
	if h.ConfigChanged(&Config{Upstream: "http://127.0.0.1:1", ResponseHeaderTimeout: "5m"}, "2m") {
		t.Fatal("equivalent effective response_header_timeout reported as changed")
	}
}

func TestAuthExcludeYAML(t *testing.T) {
	t.Parallel()
	raw := []byte("upstream: http://127.0.0.1:8080\nauth: true\nauth_exclude:\n  - /manifest.webmanifest\n  - /icon-*.png\n")
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.AuthExclude) != 2 {
		t.Fatalf("unexpected auth_exclude: %#v", cfg.AuthExclude)
	}
}

func TestIsAuthExcluded(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		exclude  []string
		path     string
		expected bool
	}{
		{name: "nil config list", path: "/manifest.webmanifest", expected: false},
		{name: "exact match", exclude: []string{"/manifest.webmanifest"}, path: "/manifest.webmanifest", expected: true},
		{name: "exact no partial", exclude: []string{"/feed"}, path: "/feedback", expected: false},
		{name: "glob prefix", exclude: []string{"/icon-*.png"}, path: "/icon-192.png", expected: true},
		{name: "glob prefix miss", exclude: []string{"/icon-*.png"}, path: "/apple-touch-icon.png", expected: false},
		{name: "dir prefix", exclude: []string{"/static/*"}, path: "/static/app.css", expected: true},
		{name: "invalid pattern ignored", exclude: []string{"manifest.webmanifest"}, path: "/manifest.webmanifest", expected: false},
		{name: "blank ignored", exclude: []string{"   "}, path: "/", expected: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := &Config{Auth: true, AuthExclude: tc.exclude}
			if got := cfg.IsAuthExcluded(tc.path); got != tc.expected {
				t.Fatalf("IsAuthExcluded(%q) = %v, want %v", tc.path, got, tc.expected)
			}
		})
	}
}

// A stream waits for its headers as long as the model thinks: the route's
// response header timeout only bounds an ordinary request.
func TestStreamIgnoresTheHeaderTimeout(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: hi\n\n")
	}))
	t.Cleanup(up.Close)

	h := New(&Config{Upstream: up.URL, ResponseHeaderTimeout: "100ms"}, "example.test", "100ms")
	if h == nil {
		t.Fatal("no handler")
	}

	plain := httptest.NewRequest(http.MethodPost, "http://example.test/v1/messages", strings.NewReader("{}"))
	plainRec := httptest.NewRecorder()
	h.ServeHTTP(plainRec, plain)
	if plainRec.Code != http.StatusBadGateway {
		t.Errorf("a slow plain request: %d, want 502", plainRec.Code)
	}

	stream := httptest.NewRequest(http.MethodPost, "http://example.test/v1/messages", strings.NewReader("{}"))
	stream.Header.Set("Accept", "text/event-stream")
	streamRec := httptest.NewRecorder()
	h.ServeHTTP(streamRec, stream)
	if streamRec.Code != http.StatusOK || !strings.Contains(streamRec.Body.String(), "data: hi") {
		t.Errorf("a slow stream: %d %q", streamRec.Code, streamRec.Body)
	}
}

// A stream reaches the client as the upstream produces it: the first event is
// readable while the upstream is still thinking about the second.
func TestStreamIsDeliveredAsItArrives(t *testing.T) {
	t.Parallel()
	const think = 400 * time.Millisecond
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f := w.(http.Flusher)
		io.WriteString(w, "data: early\n\n")
		f.Flush()
		time.Sleep(think)
		io.WriteString(w, "data: late\n\n")
		f.Flush()
	}))
	t.Cleanup(up.Close)

	h := New(&Config{Upstream: up.URL}, "example.test", "")
	if h == nil {
		t.Fatal("no handler")
	}
	live := httptest.NewServer(h)
	t.Cleanup(live.Close)

	req, err := http.NewRequest(http.MethodPost, live.URL+"/v1/messages", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	br := bufio.NewReader(resp.Body)
	start := time.Now()
	var first strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("reading the first event: %v", err)
		}
		first.WriteString(line)
		if line == "\n" {
			break
		}
	}
	if d := time.Since(start); d > think/2 {
		t.Errorf("the first event took %s, want well under %s", d, think)
	}
	if !strings.Contains(first.String(), "early") {
		t.Errorf("the first event is %q", first.String())
	}
	rest, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rest), "late") {
		t.Errorf("the rest of the stream is %q", rest)
	}
}
