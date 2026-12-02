package hf

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/trungminhdo4-glitch/modelgate/internal/testserver"
)

func rangeFixture(t *testing.T, mode testserver.RangeMode, content []byte) (*Client, *testserver.Server) {
	t.Helper()
	srv, err := testserver.New(testserver.Config{
		ID:        "org/weights",
		Current:   "main",
		Range:     mode,
		Revisions: map[string][]testserver.File{"main": {{Path: "w.bin", Content: content, LFSOID: "abc"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c, srv
}

func TestRawRangeHonoured(t *testing.T) {
	t.Parallel()
	content := []byte("0123456789abcdef")
	c, srv := rangeFixture(t, testserver.RangeHonour, content)
	data, total, err := c.RawRange(context.Background(), RepoModel, "org/weights", "main", "w.bin", 4, 6)
	if err != nil {
		t.Fatalf("RawRange: %v", err)
	}
	if string(data) != "456789" || total != int64(len(content)) {
		t.Fatalf("got %q total %d", data, total)
	}
	// A range past the end is clamped by the server to the last byte.
	data, total, err = c.RawRange(context.Background(), RepoModel, "org/weights", "main", "w.bin", 10, 100)
	if err != nil || string(data) != "abcdef" || total != 16 {
		t.Fatalf("clamped range: %q %d %v", data, total, err)
	}
	paths, ranges := srv.Paths(), srv.Ranges()
	if !strings.HasSuffix(paths[0], "/org/weights/resolve/main/w.bin") || ranges[0] != "bytes=4-9" || ranges[1] != "bytes=10-109" {
		t.Fatalf("unexpected requests %v %v", paths, ranges)
	}
	if got := srv.NonGET(); len(got) != 0 {
		t.Fatalf("non-GET requests: %v", got)
	}
}

func TestRawRangeRejectsMisbehavingServers(t *testing.T) {
	t.Parallel()
	content := make([]byte, 4096)
	for _, mode := range []testserver.RangeMode{testserver.RangeIgnore, testserver.RangeTruncate, testserver.RangeLieSize, testserver.RangeOverlong} {
		t.Run(string(mode), func(t *testing.T) {
			t.Parallel()
			c, _ := rangeFixture(t, mode, content)
			data, _, err := c.RawRange(context.Background(), RepoModel, "org/weights", "main", "w.bin", 0, 8)
			if mode == testserver.RangeLieSize {
				// The wire response is self-consistent; only the caller can
				// spot the wrong total against the tree size.
				if err != nil || len(data) != 8 {
					t.Fatalf("lie-size: %v %d", err, len(data))
				}
				return
			}
			if !errors.Is(err, ErrRangeUnsupported) || data != nil {
				t.Fatalf("mode %s: want ErrRangeUnsupported, got %v (%d bytes)", mode, err, len(data))
			}
		})
	}
}

func TestRawRangeIgnoredRangeIsNotDownloaded(t *testing.T) {
	t.Parallel()
	// The server ignores Range and streams an endless body. RawRange must
	// return without reading it; the handler stops once the write fails.
	var written atomic.Int64
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		w.WriteHeader(http.StatusOK)
		buf := make([]byte, 32<<10)
		for written.Load() < 1<<30 {
			n, err := w.Write(buf)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.RawRange(context.Background(), RepoModel, "org/w", "main", "w.bin", 0, 8)
	if !errors.Is(err, ErrRangeUnsupported) {
		t.Fatalf("want ErrRangeUnsupported, got %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("server kept streaming after the client gave up")
	}
	if n := written.Load(); n >= 1<<30 {
		t.Fatalf("client consumed the full body (%d bytes)", n)
	}
}

func TestRawRangeCrossOriginRedirectBlocked(t *testing.T) {
	t.Parallel()
	// Real Hugging Face answers /resolve/ for LFS objects with a 302 to a
	// CDN host; the client's single-origin policy blocks that hop.
	var cdnHits atomic.Int32
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnHits.Add(1)
		w.WriteHeader(http.StatusPartialContent)
	}))
	t.Cleanup(cdn.Close)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, cdn.URL+"/blob", http.StatusFound)
	}))
	t.Cleanup(api.Close)
	c, err := NewClient(api.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.RawRange(context.Background(), RepoModel, "org/w", "main", "w.bin", 0, 8); err == nil || !strings.Contains(err.Error(), "cross-origin redirect") {
		t.Fatalf("want cross-origin redirect error, got %v", err)
	}
	if cdnHits.Load() != 0 {
		t.Fatal("client contacted the redirect target")
	}
}

func TestRawRangeRejectsInvalidInputWithoutRequest(t *testing.T) {
	t.Parallel()
	c, srv := rangeFixture(t, testserver.RangeHonour, []byte("x"))
	cases := []struct {
		path        string
		off, length int64
	}{
		{"../x", 0, 1}, {"w.bin", -1, 1}, {"w.bin", 0, 0}, {"w.bin", 0, MaxRangeBytes + 1},
	}
	for _, tc := range cases {
		if _, _, err := c.RawRange(context.Background(), RepoModel, "org/weights", "main", tc.path, tc.off, tc.length); err == nil {
			t.Fatalf("%+v: expected error", tc)
		}
	}
	if n := len(srv.Paths()); n != 0 {
		t.Fatalf("invalid input reached the server (%d requests)", n)
	}
}

func TestParseContentRange(t *testing.T) {
	t.Parallel()
	good := map[string][3]int64{
		"bytes 0-7/100":   {0, 7, 100},
		"bytes 90-99/100": {90, 99, 100},
	}
	for in, want := range good {
		a, b, tot, ok := parseContentRange(in)
		if !ok || a != want[0] || b != want[1] || tot != want[2] {
			t.Fatalf("%q: got %d %d %d %v", in, a, b, tot, ok)
		}
	}
	for _, in := range []string{"", "bytes */100", "bytes 0-7/*", "bytes 7-0/100", "bytes 0-100/100", "items 0-7/100", "bytes -1-7/100", "bytes 0-7"} {
		if _, _, _, ok := parseContentRange(in); ok {
			t.Fatalf("%q: expected rejection", in)
		}
	}
}
