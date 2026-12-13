package enrichment

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clearlydefined"
	"github.com/seebom-labs/bomhort/backend/internal/ratelimit"
)

const (
	maxBody       = 10 << 20  // the same 10 MiB cap as the license resolvers
	maxRetryAfter = time.Hour // a larger or overflowing Retry-After is clamped
)

// entry is all the cache keeps: whether the source knows the package, and
// when it said so. The response body is never stored.
type entry struct {
	known bool
	at    time.Time
}

// Definite tells a source's definite answers apart from everything else.
// It gets the status (200 or 404) and the body, capped at 10 MiB; the body
// is only checked and then discarded.
type Definite func(status int, body []byte) bool

// Fetcher is the shared layer every source goes through. Like
// internal/license/cache.go it caches only definite answers: a 200 or a 404
// whose body the source's Definite accepts. A 429, a 5xx, a network error
// or an unrecognised body is never cached, so the next run asks again
// instead of keeping a wrong "no".
type Fetcher struct {
	Client          *http.Client
	Limiter         *ratelimit.TokenBucket
	TTL             time.Duration // how long a cached answer is fresh
	PrivatePrefixes []string      // PRIVATE_PACKAGE_PREFIXES: these purls never leave the process
	// Offline and Now are not guarded by mu: set them before calling Probe.
	Offline bool             // send nothing; serve the cache or report offline
	Now     func() time.Time // injectable clock for tests and the demo

	mu           sync.Mutex
	requests     int
	cache        map[string]entry // keyed by request URL
	blockedUntil time.Time        // set from Retry-After on a 429
}

// NewFetcher uses the deps.dev resolver's limits: 2 requests/s, burst 4.
func NewFetcher(ttl time.Duration) *Fetcher {
	return &Fetcher{
		Client:  &http.Client{Timeout: 20 * time.Second},
		Limiter: ratelimit.NewTokenBucket(2, 4),
		TTL:     ttl,
		Now:     time.Now,
		cache:   map[string]entry{},
	}
}

// Private reports whether a purl must not be sent to a public service. It
// reuses the license resolvers' rule (prefixes, Yarn workspaces, Maven
// ${project} modules).
func (f *Fetcher) Private(purl string) bool {
	return clearlydefined.IsPrivatePackage(purl, f.PrivatePrefixes)
}

// Requests returns how many HTTP requests were actually sent.
func (f *Fetcher) Requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

// Probe asks url whether the source knows fact.Subject and fills in the
// answer. The checks run in a fixed order: private, fresh cache, offline,
// Retry-After window, token bucket, then one GET.
func (f *Fetcher) Probe(ctx context.Context, fact Fact, url string, definite Definite) Fact {
	if f.Private(fact.Subject) { // before the cache and the network
		return fact.skip(ReasonPrivate)
	}
	now := f.Now()
	f.mu.Lock()
	e, cached := f.cache[url]
	blocked := now.Before(f.blockedUntil)
	f.mu.Unlock()
	switch {
	case cached && now.Sub(e.at) < f.TTL:
		return answer(fact, e, false, "")
	case f.Offline:
		return fallback(fact, e, cached, ReasonOffline)
	case blocked: // the source asked us to wait; do not even try
		return fallback(fact, e, cached, ReasonRateLimited)
	}
	status, resp, err := f.get(ctx, url)
	switch {
	case err != nil:
		fact.Detail = err.Error()
		return fallback(fact, e, cached, ReasonFailed)
	case status == http.StatusTooManyRequests:
		f.blockUntil(now.Add(retryAfter(resp.retryAfter)))
		return fallback(fact, e, cached, ReasonRateLimited)
	case (status == http.StatusOK || status == http.StatusNotFound) && definite(status, resp.body):
		e = entry{known: status == http.StatusOK, at: now}
		f.mu.Lock()
		f.cache[url] = e
		f.mu.Unlock()
		return answer(fact, e, false, "")
	default: // 5xx, another status or an unrecognised body: transient
		fact.Detail = fmt.Sprintf("status %d, not a definite answer", status)
		return fallback(fact, e, cached, ReasonFailed)
	}
}

// response is the part of an HTTP response Probe looks at.
type response struct {
	body       []byte // at most maxBody bytes
	retryAfter string
}

// get sends one GET. Errors are wrapped without the URL, so a package
// name never reaches a fact or a log through an error message.
func (f *Fetcher) get(ctx context.Context, rawURL string) (int, response, error) {
	if err := f.Limiter.Wait(ctx); err != nil {
		return 0, response{}, fmt.Errorf("rate limiter: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, response{}, errors.New("build request: invalid URL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "bomhort-coverage-probe")
	f.mu.Lock()
	f.requests++
	f.mu.Unlock()
	resp, err := f.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL, keep the cause
		}
		return 0, response{}, fmt.Errorf("GET: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	switch {
	case err != nil:
		return 0, response{}, fmt.Errorf("read body: %w", err)
	case len(data) > maxBody:
		return 0, response{}, errors.New("read body: larger than 10 MiB")
	}
	return resp.StatusCode, response{data, resp.Header.Get("Retry-After")}, nil
}

// blockUntil keeps the later deadline, so a short Retry-After on one
// response cannot shorten a longer wait asked for by another.
func (f *Fetcher) blockUntil(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if t.After(f.blockedUntil) {
		f.blockedUntil = t
	}
}

// answer turns a cache entry into an ok fact. A stale answer keeps its
// original FetchedAt and says why it was not refreshed.
func answer(f Fact, e entry, stale bool, why Reason) Fact {
	f.State, f.Known, f.FetchedAt, f.Stale, f.Reason = StateOK, e.known, e.at, stale, why
	return f
}

// fallback serves an expired answer as stale when there is one; otherwise
// the package is not evaluated. It never invents a "clean" answer.
func fallback(f Fact, e entry, cached bool, why Reason) Fact {
	if cached {
		return answer(f, e, true, why)
	}
	return f.skip(why)
}

// retryAfter reads Retry-After in seconds and clamps it to maxRetryAfter.
// shortcut: a missing, negative, overflowing or HTTP-date value means 60s;
// revisit if a source sends dates.
func retryAfter(h string) time.Duration {
	s, err := strconv.Atoi(h)
	if err != nil || s <= 0 {
		return time.Minute
	}
	return time.Duration(min(s, int(maxRetryAfter/time.Second))) * time.Second
}
