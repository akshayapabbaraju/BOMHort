package enrichment

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// reply is one canned answer; stub serves them in order, repeating the last.
type reply struct {
	code       int
	body       string
	retryAfter string // Retry-After header, if any
}

var (
	okReply    = reply{code: http.StatusOK, body: `{"packageKey":{}}`}
	jsonAnswer = Definite(func(_ int, b []byte) bool { return json.Valid(b) })
)

type stubServer struct {
	*httptest.Server
	mu    sync.Mutex
	paths []string // escaped request paths, in order
}

func (s *stubServer) calls() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.paths) }

func stub(t *testing.T, replies ...reply) *stubServer {
	s := &stubServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.paths = append(s.paths, r.URL.EscapedPath())
		rep := replies[min(len(s.paths), len(replies))-1]
		s.mu.Unlock()
		if rep.retryAfter != "" {
			w.Header().Set("Retry-After", rep.retryAfter)
		}
		w.WriteHeader(rep.code)
		io.WriteString(w, rep.body)
	}))
	t.Cleanup(s.Close)
	return s
}

// fetcher returns a Fetcher with a 24h TTL and a clock the test moves.
func fetcher() (*Fetcher, *time.Time) {
	clock := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f := NewFetcher(24 * time.Hour)
	f.Now = func() time.Time { return clock }
	return f, &clock
}

func probe(f *Fetcher, s *stubServer) Fact {
	return f.Probe(context.Background(), Fact{Subject: "pkg:npm/lodash@4.17.21"}, s.URL+"/p", jsonAnswer)
}

// Rule: a definite answer is cached. Revert: drop the cache lookup.
func TestProbeCachesDefiniteAnswer(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, okReply)
	probe(f, s)
	if got := probe(f, s); got.State != StateOK || !got.Known || s.calls() != 1 {
		t.Fatalf("second probe = %+v after %d calls, want cached ok after 1", got, s.calls())
	}
}

// Rule: a recognised 404 is a definite "no record" and is cached.
// Revert: don't store 404.
func TestProbeCaches404AsNoRecord(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, reply{code: http.StatusNotFound, body: `{"error":"not found"}`})
	probe(f, s)
	if got := probe(f, s); got.State != StateOK || got.Known || s.calls() != 1 {
		t.Fatalf("second probe = %+v after %d calls, want cached no-record after 1", got, s.calls())
	}
}

// Rule: a 404 the source does not recognise (proxy, wrong path) is not an
// answer. Revert: cache every 404 without asking Definite.
func TestProbeDoesNotCacheUnrecognised404(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, reply{code: http.StatusNotFound, body: "<html>Page not Found</html>"}, okReply)
	if got := probe(f, s); got.Reason != ReasonFailed {
		t.Fatalf("got %+v, want failed", got)
	}
	if got := probe(f, s); !got.Known || s.calls() != 2 {
		t.Fatalf("retry = %+v after %d calls, want known after 2", got, s.calls())
	}
}

// Rule: a 429 is not cached and Retry-After is honoured.
// Revert: ignore blockedUntil, or cache the 429.
func TestProbeHonoursRetryAfter(t *testing.T) {
	f, clock := fetcher()
	s := stub(t, reply{code: http.StatusTooManyRequests, retryAfter: "30"}, okReply)
	if got := probe(f, s); got.Reason != ReasonRateLimited {
		t.Fatalf("got %+v, want rate_limited", got)
	}
	*clock = clock.Add(10 * time.Second)
	if got := probe(f, s); got.Reason != ReasonRateLimited || s.calls() != 1 {
		t.Fatalf("inside Retry-After: %+v after %d calls, want rate_limited without a call", got, s.calls())
	}
	*clock = clock.Add(21 * time.Second)
	if got := probe(f, s); got.State != StateOK || !got.Known || s.calls() != 2 {
		t.Fatalf("after Retry-After: %+v after %d calls, want a fresh ok", got, s.calls())
	}
}

// Rule: a 429 without Retry-After still blocks for 60s. Revert: fall back to 0.
func TestProbeMissingRetryAfterWaits60s(t *testing.T) {
	f, clock := fetcher()
	s := stub(t, reply{code: http.StatusTooManyRequests}, okReply)
	probe(f, s)
	*clock = clock.Add(59 * time.Second)
	if got := probe(f, s); got.Reason != ReasonRateLimited || s.calls() != 1 {
		t.Fatalf("at +59s: %+v after %d calls, want rate_limited without a call", got, s.calls())
	}
}

// Rule: Retry-After is clamped to 1h, bad values mean 60s, and a shorter
// deadline never replaces a longer one. Revert: no clamp, or overwrite.
func TestRetryAfterClampAndLaterDeadline(t *testing.T) {
	for h, want := range map[string]time.Duration{
		"30": 30 * time.Second, "": time.Minute, "-5": time.Minute, "soon": time.Minute,
		"10000000000": time.Hour, "99999999999999999999": time.Minute,
	} {
		if got := retryAfter(h); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", h, got, want)
		}
	}
	f, clock := fetcher()
	f.blockUntil(clock.Add(time.Hour))
	f.blockUntil(clock.Add(time.Second))
	if !f.blockedUntil.Equal(clock.Add(time.Hour)) {
		t.Fatalf("blockedUntil = %v, want the later deadline", f.blockedUntil)
	}
}

// Rule: a 5xx is transient and never cached; the fact says why.
// Revert: cache any status.
func TestProbeDoesNotCache5xx(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, reply{code: http.StatusServiceUnavailable}, okReply)
	if got := probe(f, s); got.Reason != ReasonFailed || !strings.Contains(got.Detail, "status 503") {
		t.Fatalf("got %+v, want failed with status 503 detail", got)
	}
	if got := probe(f, s); got.State != StateOK || !got.Known || s.calls() != 2 {
		t.Fatalf("retry = %+v after %d calls, want ok after 2", got, s.calls())
	}
}

// Rule: offline sends nothing. Revert: remove the offline switch.
func TestProbeOfflineWithoutCache(t *testing.T) {
	f, _ := fetcher()
	f.Offline = true
	s := stub(t, okReply)
	if got := probe(f, s); got.State != StateNotEvaluated || got.Reason != ReasonOffline || s.calls() != 0 {
		t.Fatalf("got %+v after %d calls, want not_evaluated/offline and no call", got, s.calls())
	}
}

// Rule: offline with a fresh answer is simply ok, not stale.
// Revert: check offline before the fresh cache.
func TestProbeOfflineUsesFreshCache(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, okReply)
	probe(f, s)
	f.Offline = true
	if got := probe(f, s); got.State != StateOK || got.Stale || got.Reason != "" {
		t.Fatalf("got %+v, want fresh ok", got)
	}
}

// Rule: offline serves an expired answer as stale with its original time.
// Revert: reset FetchedAt, or drop the stale answer.
func TestProbeOfflineServesStale(t *testing.T) {
	f, clock := fetcher()
	s := stub(t, okReply)
	fetched := *clock
	probe(f, s)
	f.Offline = true
	*clock = clock.Add(25 * time.Hour)
	got := probe(f, s)
	if got.State != StateOK || !got.Stale || !got.FetchedAt.Equal(fetched) || got.Reason != ReasonOffline || s.calls() != 1 {
		t.Fatalf("got %+v, want stale ok fetched at %v", got, fetched)
	}
}

// Rule: when a refresh fails (5xx, then 429), the expired answer is served
// as stale with the reason. Revert: drop the stale answer.
func TestProbeServesStaleWhenSourceFails(t *testing.T) {
	f, clock := fetcher()
	s := stub(t, okReply, reply{code: http.StatusBadGateway}, reply{code: http.StatusTooManyRequests})
	fetched := *clock
	probe(f, s)
	*clock = clock.Add(25 * time.Hour)
	for _, want := range []Reason{ReasonFailed, ReasonRateLimited} {
		if got := probe(f, s); !got.Stale || !got.Known || got.Reason != want || !got.FetchedAt.Equal(fetched) {
			t.Fatalf("got %+v, want stale ok with reason %s", got, want)
		}
	}
}

// Rule: an answer older than the TTL is fetched again. Revert: ignore TTL.
func TestProbeRefetchesAfterTTL(t *testing.T) {
	f, clock := fetcher()
	s := stub(t, okReply)
	probe(f, s)
	*clock = clock.Add(25 * time.Hour)
	if got := probe(f, s); got.Stale || s.calls() != 2 {
		t.Fatalf("got %+v after %d calls, want a fresh answer after 2", got, s.calls())
	}
}

// Rule: a private purl never leaves the process. Revert: guard after GET.
func TestProbeNeverSendsPrivateNames(t *testing.T) {
	f, _ := fetcher()
	f.PrivatePrefixes = []string{"pkg:npm/internal-x"}
	s := stub(t, okReply)
	for _, p := range []string{"pkg:npm/internal-x@1.0.0", "pkg:npm/my-app@0.0.0-use.local"} {
		if got := f.Probe(context.Background(), Fact{Subject: p}, s.URL+"/"+p, jsonAnswer); got.Reason != ReasonPrivate {
			t.Errorf("%s: got %+v, want private", p, got)
		}
	}
	if s.calls() != 0 {
		t.Fatalf("private names sent: %v", s.paths)
	}
}

// Rule: a 200 with a bad body is not an answer. Revert: cache before Definite.
func TestProbeDoesNotCacheBadJSON(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, reply{code: http.StatusOK, body: "<html>"}, okReply)
	if got := probe(f, s); got.Reason != ReasonFailed {
		t.Fatalf("got %+v, want failed", got)
	}
	if got := probe(f, s); got.State != StateOK || s.calls() != 2 {
		t.Fatalf("retry = %+v after %d calls, want ok after 2", got, s.calls())
	}
}

// Rule: Probe stops reading a body at 10 MiB. The server never stops
// sending, so without the LimitReader the read only ends at the client
// timeout. Revert: remove the LimitReader, or the size check.
func TestProbeStopsReadingAt10MiB(t *testing.T) {
	chunk := []byte(strings.Repeat("a", 32<<10))
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `"`)
		for {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	t.Cleanup(s.Close)
	f, _ := fetcher()
	f.Client.Timeout = 5 * time.Second
	got := f.Probe(context.Background(), Fact{Subject: "pkg:npm/lodash@4.17.21"}, s.URL, jsonAnswer)
	if got.Reason != ReasonFailed || !strings.Contains(got.Detail, "10 MiB") {
		t.Fatalf("got %+v, want failed: larger than 10 MiB", got)
	}
}

// Rule: a failure keeps its cause but never the URL with the package name.
func TestProbeFailureDetailHasNoURL(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, okReply)
	s.Close() // connection refused
	got := f.Probe(context.Background(), Fact{Subject: "pkg:npm/lodash@4.17.21"}, s.URL+"/npm/lodash", jsonAnswer)
	if got.Reason != ReasonFailed || got.Detail == "" || strings.Contains(got.Detail, "lodash") {
		t.Fatalf("got %+v, want failed with a detail that names no package", got)
	}
}
