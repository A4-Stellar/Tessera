package tessera

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

func TestETagCacheRevalidatesAndServesCachedBody(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Cache-Control", "private, max-age=0")
		_, _ = w.Write([]byte(`{"total_assets":7}`))
	}))
	defer server.Close()

	client, err := NewClient(WithBaseURL(server.URL), WithHTTPClient(server.Client()), WithETagCache())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := client.GetStats(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("expected two origin requests (200 then 304), got %d", got)
	}
}

func TestIterHoldersStopsAfterConsumerBreak(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = fmt.Fprint(w, `[{"address":"GONE","balance":"1","share_percent":100}]`)
	}))
	defer server.Close()
	client, err := NewClient(WithBaseURL(server.URL), WithMaxRetries(0))
	if err != nil {
		t.Fatal(err)
	}
	for holder, err := range client.IterHolders(context.Background(), 1) {
		if err != nil || holder.Address != "GONE" {
			t.Fatalf("unexpected iterator result: %#v, %v", holder, err)
		}
		break
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("consumer break should stop pagination, got %d requests", got)
	}
}

func TestIterHoldersCancellation(t *testing.T) {
	client, err := NewClient(WithBaseURL("http://localhost:8080"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	seen := false
	for _, err := range client.IterHolders(ctx, 1) {
		seen = true
		if err != context.Canceled {
			t.Fatalf("expected context cancellation, got %v", err)
		}
	}
	if !seen {
		t.Fatal("expected cancellation to be yielded")
	}
}

func TestIterEventsPaginates(t *testing.T) {
	var offsets []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset := r.URL.Query().Get("offset")
		offsets = append(offsets, offset)
		page, _ := strconv.Atoi(offset)
		if page == 0 {
			items := make([]DiagnosticEvent, iteratorPageSize)
			for i := range items {
				items[i].EventType = "transfer"
			}
			_ = json.NewEncoder(w).Encode(AssetEventsResponse{AssetID: 1, Diagnostics: items})
			return
		}
		_ = json.NewEncoder(w).Encode(AssetEventsResponse{AssetID: 1, Diagnostics: []DiagnosticEvent{{EventType: "mint"}}})
	}))
	defer server.Close()
	client, err := NewClient(WithBaseURL(server.URL), WithMaxRetries(0))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for event, err := range client.IterEvents(context.Background(), 1) {
		if err != nil {
			t.Fatal(err)
		}
		if event.EventType == "" {
			t.Fatal("event type must be preserved")
		}
		count++
	}
	if count != iteratorPageSize+1 || len(offsets) != 2 || offsets[1] != "100" {
		t.Fatalf("expected two pages and 101 events, got offsets=%v count=%d", offsets, count)
	}
}

func TestRESTInjectsW3CTraceparent(t *testing.T) {
	previous := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(previous) })
	want := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("traceparent"); got != want {
			t.Errorf("traceparent = %q, want %q", got, want)
		}
		_, _ = fmt.Fprint(w, `{"total_assets":1}`)
	}))
	defer server.Close()
	client, err := NewClient(WithBaseURL(server.URL), WithMaxRetries(0))
	if err != nil {
		t.Fatal(err)
	}
	traceID, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	spanID, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	spanContext := trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled})
	ctx := trace.ContextWithSpanContext(context.Background(), spanContext)
	_, err = client.executeRequest(ctx, http.MethodGet, "/v1/stats", url.Values{}, nil)
	if err != nil {
		t.Fatal(err)
	}
}
