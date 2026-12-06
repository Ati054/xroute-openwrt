package xdrive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRouterXDriveLimitsApplyToDefaultsAndOversizedSettings(t *testing.T) {
	SetClientMemoryBudget(16 << 20)
	t.Cleanup(func() { SetClientMemoryBudget(0) })
	for _, config := range []*Config{{}, {Concurrency: ^uint32(0), SegmentBytes: ^uint32(0)}} {
		p := paramsForStorage(config, &driveStorage{}).forClient()
		if p.segmentBytes != defaultSegmentBytes || p.receiveLimit() != defaultSegmentBytes || p.concurrency != 4 {
			t.Fatalf("router defaults or oversized settings produced %+v", p)
		}
	}
	if p := paramsForStorage(&Config{}, &driveStorage{}); p.concurrency != 64 || p.receiveLimit() != maxSegmentBytes {
		t.Fatalf("standalone server defaults changed: %+v", p)
	}
}

func TestTemplateChecksResponseSizeWithoutContentLength(t *testing.T) {
	for _, size := range []int{64, 65} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = io.Copy(w, bytes.NewReader(make([]byte, size)))
		}))
		store := templateStorage{templateShared: &templateShared{tmpl: &storageTemplate{
			Get: opTemplate{URL: server.URL},
		}}, client: server.Client(), inflight: make(chan struct{}, 1)}
		ctx := context.WithValue(context.Background(), maxBodyKey{}, int64(64))
		body, err := store.Get(ctx, "segment")
		server.Close()
		switch size {
		case 64:
			if err != nil || len(body) != size {
				t.Fatalf("response exactly at the bound: %d bytes, %v", len(body), err)
			}
		default:
			if err == nil || !strings.Contains(err.Error(), "byte cap") || body != nil {
				t.Fatalf("oversized streamed response: %d bytes, %v", len(body), err)
			}
		}
		if len(store.inflight) != 0 {
			t.Fatal("response leaked its concurrency slot")
		}
	}
}

type stalledUpload struct {
	Storage
	called chan struct{}
}

func (s *stalledUpload) Put(ctx context.Context, _ string, _ []byte) error {
	s.called <- struct{}{}
	<-ctx.Done()
	return ctx.Err()
}

func TestWALAppliesBackpressureBeforeAllocatingQueuedSegments(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	store := &stalledUpload{called: make(chan struct{}, 8)}
	writer := newWALWriter(ctx, store, "stream", params{segmentBytes: 64, concurrency: 1, flushInterval: time.Hour})
	done := make(chan error, 1)
	go func() {
		_, err := writer.Write(make([]byte, 10*writer.segmentBytes))
		done <- err
	}()
	select {
	case <-store.called:
	case <-ctx.Done():
		t.Fatal("first segment never reached storage")
	}
	select {
	case err := <-done:
		t.Fatalf("Write returned before a stalled upload released its slot: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	writer.mu.Lock()
	queued := len(writer.buf)
	writer.mu.Unlock()
	if queued > writer.segmentBytes {
		t.Fatalf("stalled writer buffered %d bytes", queued)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel did not unblock the writer: %v", err)
	}
	writer.wg.Wait()
}
