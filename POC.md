# Enrichment coverage probe (throwaway prototype)

This branch lives on my fork. It is a throwaway prototype for the coverage
discussion in issue #837 and for my LFX Mentorship application
("BOMHort: Dependency Intelligence"). It is **not an upstream PR**. It does not
implement #509 (outdated), #510 (EOL), #516 (checksums) or #529
(deprecated/yanked). Those issues are reserved for the mentorship.

For every package in an SBOM, the probe asks each source one question: *do you
have a record of this package?* It records the answer as a state, a reason and
the time it was fetched, then prints a coverage table per source and ecosystem.
That is the shape of the week 1-2 "research note on source coverage over real
SBOMs".

It never parses, stores or prints versions, EOL dates, yanked/deprecated status,
checksums or verdicts. The responses do contain such data. Each body is read (at
most 10 MiB), its shape is checked (for example, that it is valid JSON), and then
it is discarded. The only thing cached is a bool ("the source knows this
package") and a timestamp.

It adds two new directories and this file. It edits no existing file, adds no
dependency, changes no schema and adds no API or UI.

## Files

| File (`backend/`) | Lines | What it does |
|---|---|---|
| `internal/enrichment/fact.go` | 74 | `State`, `Reason`, `Fact`, `Source`, `Disabled` |
| `internal/enrichment/fetch.go` | 195 | the shared layer (`Probe`, below) |
| `internal/enrichment/depsdev.go` | 74 | does deps.dev have a record of this package? |
| `internal/enrichment/eol.go` | 43 | does an explicitly mapped endoflife.date product exist? |
| `internal/enrichment/coverage.go` | 79 | facts -> table (source x ecosystem) |
| `internal/enrichment/fetch_test.go` | 280 | 17 tests, each pinned to a fetch rule |
| `internal/enrichment/sources_test.go` | 74 | 3 tests: reason order, 404 shapes, mapping, disabled |
| `internal/enrichment/coverage_test.go` | 31 | 1 test: counts and oldest age |
| `cmd/enrich-demo/main.go` | 141 | runs the probe over one SBOM |
| `cmd/enrich-demo/eol-map.json` | 3 | `golang/stdlib -> go`, the only mapped product |

`fetch.go` covers:
- the private guard
- the TTL cache
- definite-only caching
- the token bucket
- the 10 MiB cap
- Retry-After
- offline mode
- error details

These packages are reused without modification:
- `ratelimit.NewTokenBucket`
- `clearlydefined.IsPrivatePackage` (prefixes, Yarn workspaces, Maven `${project}`)
- `depsdev.ExtractPackageVersion` and `DefaultBaseURL`
- `purl.Parse` and `Key`
- `sbom.Parse`

Two rules are mirrored from existing code:
- only definite answers are cached, as in `internal/license/cache.go`
- nothing is sent while blocked, as in `github/resolver.go`

## Run it

It needs Go >= 1.26.9 (tested with go1.26.12). From `backend/`:

```sh
go test ./internal/enrichment/... -race -count=3 -v      # no network
PRIVATE_PACKAGE_PREFIXES=pkg:golang/go.uber.org go run ./cmd/enrich-demo -sbom ../sboms/_example-intoto.spdx.json
PRIVATE_PACKAGE_PREFIXES=pkg:golang/go.uber.org ENRICH_OFFLINE=1 go run ./cmd/enrich-demo -sbom ../sboms/_example-intoto.spdx.json
PRIVATE_PACKAGE_PREFIXES=pkg:golang/go.uber.org go run ./cmd/enrich-demo -sbom internal/sbom/testdata/trivy_alpine_cdx_1_7.cdx.json
```

`-skip depsdev,eol` reports a source as `disabled` without contacting it.
`go.uber.org/zap` is a public module. Here it stands in for a private one, so
that the guard has something to block.

## States, reasons and what counts as coverage

| Fact | Meaning | Table column |
|---|---|---|
| `ok`, `Known=true` | the source has a record: HTTP 200 with a valid JSON body | KNOWN (the only column that counts as coverage) |
| `ok`, `Known=false` | a definite "no record": a 404 in the source's own recognised shape | NO_RECORD |
| `ok`, `Stale=true` | an answer older than the TTL, served with its original `FetchedAt` because the refresh was offline, rate limited or failed. `Reason` says which. | STALE (also counted in KNOWN or NO_RECORD) |
| `not_evaluated` | no answer. The reason is one of `no_purl`, `private`, `unsupported_ecosystem`, `no_version`, `no_mapping`, `disabled`, `offline`, `rate_limited` or `failed`. A failed fact keeps a short `Detail`, with the URL removed. | NOT_EVALUATED |

A missing answer is never reported as "clean". A 404 counts as definite only
when the source's own 404 shape is recognised:
- **deps.dev:** it answers an unknown package with the body `package not found`
  (checked 2026-12-13). Any other 404 (a proxy or a wrong path) is `failed` and
  is not cached.
- **endoflife.date:** an unknown product gets the site-wide HTML 404 page,
  which a wrong path also gets. So a 404 from endoflife.date is never definite.

`no_version` and `no_mapping` are gaps this tool causes, not gaps in the
source:
- **`no_version`:** the version in the SBOM is missing or a placeholder, such
  as `unknown` or `${project.version}`.
- **`no_mapping`:** there is no package-to-product mapping.

The order inside a source is: `no_purl`, then `private`, then
`unsupported_ecosystem` or `no_mapping`, then `no_version`. After that,
`Fetcher.Probe` runs these checks in order:
1. private guard
2. fresh cache hit
3. offline
4. Retry-After window
5. token bucket
6. a single GET

Retry-After is read in seconds and clamped to 1 h. A missing, negative or
unparsable value means 60 s, and the later of two deadlines wins.

## What is real and what is simulated

**Real:**
- SBOM parsing, with BOMHort's own `sbom.Parse`.
- The phase 1 requests to `https://api.deps.dev/v3/systems/{system}/packages/{name}`
  and `https://endoflife.date/api/v1/products/{product}`.
- The endpoint checks with curl on 2026-12-13 (13:21Z and 13:39Z):
  - deps.dev npm/lodash 200
  - deps.dev go/stdlib 200 (deps.dev *does* know Go's stdlib)
  - escaped cobra path 200
  - deps.dev unknown package 404 `text/plain` "package not found"
  - endoflife.date `go` 200 JSON
  - endoflife.date unknown product 404 HTML

**Simulated:**
- Every test server.
- Demo phase 2: network off, clock +25 h.
- Demo phase 3: clock +25 h, and an in-process `http.RoundTripper` answers every
  deps.dev request with `429 Retry-After: 120`. It uses the real deps.dev URLs,
  so the cache keys are the same as in phase 1, and the expired answers are
  served as stale.

**Not tested here:**
- a real 429 or 5xx from either source
- concurrent `Probe` calls: `-race` passes, but no test calls Probe from several
  goroutines, and two goroutines can send duplicate requests for one URL

## Tests and deliberate breaks

There are 20 tests. Each rule was broken once in the new code, the suite was run,
and the file was restored. I checked each restore by SHA-256. A small script
does this, replacing one line at a time. **All 29 of the breaks I tried were
caught by their pinned test.** These are the breaks I chose, so they do not prove
that no break can get through.

| # | Rule / deliberate break | Pinned test | Tests that failed | Pinned test failed? |
|---|---|---|---|---|
| 1 | cache only definite answers: drop cache lookup | TestProbeCachesDefiniteAnswer | TestProbeCaches404AsNoRecord, TestProbeCachesDefiniteAnswer, TestProbeOfflineUsesFreshCache | yes |
| 2 | 404 is a cached definite negative: don't store 404 | TestProbeCaches404AsNoRecord | TestProbeCaches404AsNoRecord | yes |
| 3 | unrecognised (HTML) 404 not cached: skip Definite for 404 | TestProbeDoesNotCacheUnrecognised404 | TestDepsDev404Shape, TestEOLMappingAndDisabled, TestProbeDoesNotCacheUnrecognised404 | yes |
| 4 | 429 not cached: cache 429 as no-record | TestProbeHonoursRetryAfter | TestProbeHonoursRetryAfter, TestProbeMissingRetryAfterWaits60s, TestProbeServesStaleWhenSourceFails | yes |
| 5 | Retry-After honoured: ignore blockedUntil | TestProbeHonoursRetryAfter | TestProbeHonoursRetryAfter, TestProbeMissingRetryAfterWaits60s | yes |
| 6 | Retry-After honoured: parse it as 0s | TestProbeHonoursRetryAfter | TestProbeHonoursRetryAfter, TestRetryAfterClampAndLaterDeadline | yes |
| 7 | missing Retry-After falls back to 0 instead of 60s | TestProbeMissingRetryAfterWaits60s | TestProbeMissingRetryAfterWaits60s, TestRetryAfterClampAndLaterDeadline | yes |
| 8 | Retry-After clamp: remove the 1h clamp | TestRetryAfterClampAndLaterDeadline | TestRetryAfterClampAndLaterDeadline | yes |
| 9 | keep the later deadline: always overwrite | TestRetryAfterClampAndLaterDeadline | TestRetryAfterClampAndLaterDeadline | yes |
| 10 | 5xx not cached: cache any other status | TestProbeDoesNotCache5xx | TestEOLMappingAndDisabled, TestProbeDoesNotCache5xx, TestProbeDoesNotCacheBadJSON, TestProbeDoesNotCacheUnrecognised404, TestProbeServesStaleWhenSourceFails | yes |
| 11 | failed facts keep an error detail: drop it | TestProbeDoesNotCache5xx | TestProbeDoesNotCache5xx | yes |
| 12 | error detail never carries the URL: keep url.Error | TestProbeFailureDetailHasNoURL | TestProbeFailureDetailHasNoURL | yes |
| 13 | offline sends nothing: remove offline switch | TestProbeOfflineWithoutCache | TestProbeOfflineServesStale, TestProbeOfflineWithoutCache | yes |
| 14 | offline checked after the fresh cache: swap the order | TestProbeOfflineUsesFreshCache | TestProbeOfflineUsesFreshCache | yes |
| 15 | offline serves stale with original time: reset FetchedAt | TestProbeOfflineServesStale | TestProbeOfflineServesStale, TestProbeServesStaleWhenSourceFails | yes |
| 16 | offline serves stale: drop the stale answer | TestProbeOfflineServesStale | TestProbeOfflineServesStale, TestProbeServesStaleWhenSourceFails | yes |
| 17 | 5xx/429 refresh failure serves stale: drop it on 5xx | TestProbeServesStaleWhenSourceFails | TestProbeServesStaleWhenSourceFails | yes |
| 18 | TTL refetch: ignore TTL | TestProbeRefetchesAfterTTL | TestProbeOfflineServesStale, TestProbeRefetchesAfterTTL, TestProbeServesStaleWhenSourceFails | yes |
| 19 | private names never sent: no guard in Probe | TestProbeNeverSendsPrivateNames | TestProbeNeverSendsPrivateNames | yes |
| 20 | bad JSON not cached: cache 200 before Definite | TestProbeDoesNotCacheBadJSON | TestProbeDoesNotCacheBadJSON | yes |
| 21 | 10 MiB cap: remove the LimitReader | TestProbeStopsReadingAt10MiB | TestProbeStopsReadingAt10MiB | yes |
| 22 | 10 MiB cap: remove the size check | TestProbeStopsReadingAt10MiB | TestProbeStopsReadingAt10MiB | yes |
| 23 | deps.dev: private checked before ecosystem | TestDepsDevReasons | TestDepsDevReasons | yes |
| 24 | deps.dev: placeholder version is no_version, not no_purl | TestDepsDevReasons | TestDepsDevReasons | yes |
| 25 | deps.dev: only its own 404 body is definite | TestDepsDev404Shape | TestDepsDev404Shape | yes |
| 26 | endoflife.date: private checked before mapping | TestEOLMappingAndDisabled | TestEOLMappingAndDisabled | yes |
| 27 | endoflife.date: unmapped package sends nothing | TestEOLMappingAndDisabled | TestEOLMappingAndDisabled | yes |
| 28 | endoflife.date: its HTML 404 is never definite | TestEOLMappingAndDisabled | TestEOLMappingAndDisabled | yes |
| 29 | coverage: only Known answers count as KNOWN | TestCoverageCountsAndOldest | TestCoverageCountsAndOldest | yes |

## Measured output (2026-12-13)

These numbers come from two small repo fixtures. They do not measure real-world
coverage.

**Input 1:** `sboms/_example-intoto.spdx.json`
- sha256 `9aa1b157616b135c73306a84fb04223b053c6d61d0175eec00d45b1ef6c105ed`
- creators: `syft-1.40.0`, `buildkit-0.28.0`
- 13 packages
- in the repo since #19; whether it is unmodified scanner output or hand-trimmed
  is unverified

The following was measured by this probe on `../sboms/_example-intoto.spdx.json`
at 2026-12-13T13:47:52Z. Phase 1 sent 10 HTTP requests.

```
SOURCE          ECOSYSTEM  TOTAL  KNOWN  NO_RECORD  STALE  NOT_EVALUATED            OLDEST
deps.dev        apk        2      0      0          0      unsupported_ecosystem=2  -
deps.dev        golang     10     9      0          0      private=1                4s
deps.dev        none       1      0      0          0      no_purl=1                -
endoflife.date  apk        2      0      0          0      no_mapping=2             -
endoflife.date  golang     10     1      0          0      no_mapping=8 private=1   1s
endoflife.date  none       1      0      0          0      no_purl=1                -
```

The other phases on the same input:

| Phase | HTTP requests | Result |
|---|---|---|
| 2 (simulated): offline, clock +25 h | 0 | deps.dev golang `KNOWN=9 STALE=9`, `OLDEST 25h0m0s` |
| 3 (simulated): in-process 429 | 1 | deps.dev golang `KNOWN=9 STALE=9` |
| `ENRICH_OFFLINE=1` at 13:48:23Z, fresh process, no persistent cache | 0 | deps.dev golang `offline=9 private=1` |

In phase 3, one 429 blocked the other 8 requests, and the expired answers were
served as stale.

An earlier live run at 2026-12-13T13:46:36Z hit a real transient failure: deps.dev
golang showed `KNOWN=7 failed=2`. The layer handled it as designed:
- the two failures were not cached
- phase 2 then showed them as `offline=2`
- phase 3 showed them as `rate_limited=2`

That run predates the failure-detail printing, so I don't know the cause. The
`none` row is the image root package `example-server`, which has no purl.

**Input 2:** `backend/internal/sbom/testdata/trivy_alpine_cdx_1_7.cdx.json`
- sha256 `733f90c7e74484fd3a48115f2d8a11eb11c11ed213bd016fe0182cd401e69db4`
- real trivy 0.77.0 output for `alpine:3.20`, per `testdata/README.md`

The following was measured by this probe at 2026-12-13T13:48:24Z. It sent 0 HTTP
requests.

```
deps.dev        apk   14  0  0  0  unsupported_ecosystem=14  -
deps.dev        none  1   0  0  0  no_purl=1                 -
endoflife.date  apk   14  0  0  0  no_mapping=14             -
```

deps.dev has no apk system, so the probe does not ask it about any of these
packages. An enrichment layer has to show that as `unsupported_ecosystem`, not
as "nothing outdated".

## Limits and shortcuts

- `shortcut: Retry-After is read as seconds only; an HTTP date means 60s; revisit if a source sends dates.`
- `shortcut: no_version is detected by re-running depsdev.ExtractPackageVersion with a dummy version; revisit by exporting depsdev.extractPackage.`
- The cache is in memory only. A new process starts empty, so `ENRICH_OFFLINE=1`
  on its own can only report `offline`. Persisting fetch outcomes would need a
  schema change, and that needs maintainer approval (#837 slice 4).
- There is one `Fetcher` per source, and the Retry-After block applies to the
  whole source.
- Not implemented: retries, backoff, request deduplication, concurrency, the
  batch endpoint (`v3alpha` versionbatch).
- `Offline` and `Now` must be set before `Probe` is called. They are not guarded
  by the mutex.
- The TTL is a fixed 24 h. Freshness should come from the source's own data
  date (lsmith77's pointer on #837); this prototype does not do that.
- The endoflife.date mapping is one hand-written line. Mapping package names to
  products is an open #510 design question, which is why everything else
  reports `no_mapping`.
- Vocabulary still to reconcile:
  - `no_version` and `no_mapping` are not in #837.
  - `not_applicable` (first-party, `license/source.go:31`) is missing.
  - PR #739 uses `no_ecosystem` where this prototype uses
    `unsupported_ecosystem`.
- This code was written with AI assistance. The applicant must review it, be
  able to explain every line, and commit it with their own DCO sign-off and no
  AI co-author trailer.

## Diagrams

Orange nodes are this prototype or a proposal. None of them are upstream.

```mermaid
flowchart LR
  subgraph today["BOMHort today"]
    ING[ingestion-watcher] --> Q[(ClickHouse queue)]
    Q --> PW["parsing-worker<br/>resolvers: GitHub, npm, NuGet,<br/>deps.dev, Packagist, PyPI, ClearlyDefined"]
    PW --> DB[("sbom_packages<br/>registry_license_cache")]
    DB --> API[api-gateway]
    API --> UI["Angular UI / MCP read-only"]
  end
  subgraph poc["this prototype (fork only)"]
    SBOM["SBOM file"] --> SP["sbom.Parse (reused)"]
    SP --> SRC["DepsDev / EOL sources"]
    SRC --> FW["Fetcher.Probe: private guard, TTL cache (bool + time),<br/>definite-only caching, 10 MiB cap, token bucket, Retry-After, offline"]
    FW -.-> EXT["api.deps.dev, endoflife.date"]
    FW --> FACT["Fact: source, endpoint, known, stale,<br/>state, reason, fetched_at, detail"]
    FACT --> TAB["coverage table (CLI)"]
  end
  TAB -. "proposed, needs design review" .-> COV["GET /api/v1/enrichment/coverage (#837)"]
  COV -.-> API
  classDef newc fill:#ffe6cc,stroke:#d79b00,stroke-dasharray: 5 3;
  class SBOM,SP,SRC,FW,EXT,FACT,TAB,COV newc;
```

```mermaid
flowchart TD
  R["Evaluate(purl)"] --> S1{"purl parses?"}
  S1 -- no --> N0["not_evaluated (no_purl)"]
  S1 -- yes --> S2{"private?"}
  S2 -- yes --> N1["not_evaluated (private)<br/>no cache, no network"]
  S2 -- no --> S3{"ecosystem supported /<br/>product mapped / usable version?"}
  S3 -- no --> N2["not_evaluated (unsupported_ecosystem /<br/>no_mapping / no_version)"]
  S3 -- yes --> P1{"Probe: fresh cache hit?"}
  P1 -- yes --> O1["ok (cached)"]
  P1 -- no --> P2{"offline, or inside<br/>Retry-After window?"}
  P2 -- yes --> F1{"expired entry cached?"}
  F1 -- yes --> O2["ok, Stale=true<br/>original fetched_at, reason offline / rate_limited"]
  F1 -- no --> N3["not_evaluated (offline / rate_limited)"]
  P2 -- no --> G{"one GET, body capped at 10 MiB"}
  G -- "200 + valid JSON" --> O3["ok, Known=true, cached"]
  G -- "404 in the source's own shape" --> O4["ok, Known=false, cached"]
  G -- "429" --> N4["block until Retry-After (clamped 1h), not cached<br/>stale or rate_limited"]
  G -- "5xx / network / unrecognised body or 404" --> N5["not cached, Detail kept<br/>stale or failed"]
  classDef ok fill:#d5e8d4,stroke:#82b366;
  classDef ne fill:#fff2cc,stroke:#d6b656;
  class O1,O2,O3,O4 ok;
  class N0,N1,N2,N3,N4,N5 ne;
```
