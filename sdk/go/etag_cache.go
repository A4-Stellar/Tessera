package tessera

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
)

const (
	etagCacheCapacity  = 256
	etagCacheBodyLimit = 8 << 20
)

type etagEntry struct {
	etag   string
	header http.Header
	body   []byte
}

type etagCacheTransport struct {
	base    http.RoundTripper
	mu      sync.Mutex
	entries map[string]etagEntry
	order   []string
}

func newETagCacheTransport(base http.RoundTripper) *etagCacheTransport {
	return &etagCacheTransport{base: base, entries: make(map[string]etagEntry)}
}

func (t *etagCacheTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		return t.base.RoundTrip(req)
	}

	key := etagRequestKey(req)
	t.mu.Lock()
	cached, hasCached := t.entries[key]
	t.mu.Unlock()

	outgoing := req.Clone(req.Context())
	outgoing.Header = req.Header.Clone()
	if hasCached && cached.etag != "" && outgoing.Header.Get("If-None-Match") == "" {
		outgoing.Header.Set("If-None-Match", cached.etag)
	}

	resp, err := t.base.RoundTrip(outgoing)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotModified && hasCached {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		header := cached.header.Clone()
		for name, values := range resp.Header {
			header[name] = append([]string(nil), values...)
		}
		return &http.Response{
			Status:        "200 OK",
			StatusCode:    http.StatusOK,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        header,
			Body:          io.NopCloser(bytes.NewReader(cached.body)),
			ContentLength: int64(len(cached.body)),
			Request:       req,
		}, nil
	}

	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == "" ||
		strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "no-store") ||
		resp.Header.Get("Vary") == "*" {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) <= etagCacheBodyLimit && len(resp.Header.Values("Set-Cookie")) == 0 {
		t.store(key, etagEntry{etag: resp.Header.Get("ETag"), header: resp.Header.Clone(), body: body})
	}
	return resp, nil
}

func (t *etagCacheTransport) store(key string, entry etagEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.entries[key]; !exists {
		if len(t.order) >= etagCacheCapacity {
			oldest := t.order[0]
			t.order = t.order[1:]
			delete(t.entries, oldest)
		}
		t.order = append(t.order, key)
	}
	t.entries[key] = entry
}

func etagRequestKey(req *http.Request) string {
	var b strings.Builder
	b.WriteString(req.Method)
	b.WriteByte('\n')
	b.WriteString(req.URL.String())
	b.WriteByte('\n')
	keys := make([]string, 0, len(req.Header))
	for key := range req.Header {
		lower := strings.ToLower(key)
		if lower != "if-none-match" && lower != "traceparent" && lower != "tracestate" && lower != "baggage" {
			keys = append(keys, lower)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		b.WriteString(key)
		b.WriteByte(':')
		for _, value := range req.Header.Values(key) {
			b.WriteString(value)
			b.WriteByte('\x00')
		}
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}
