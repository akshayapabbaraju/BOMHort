// Command enrich-demo runs the enrichment coverage probe over one SBOM and
// prints, per source and ecosystem, how many packages each source could
// evaluate and why the rest were not. Prototype for issue #837 only: it
// computes no outdated, EOL or other signal.
//
// Phase 1 is real (live deps.dev and endoflife.date, or ENRICH_OFFLINE=1).
// Phases 2 and 3 are simulated: the clock moves 25h with the network off,
// then every deps.dev request is answered in-process with a 429.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
	"github.com/seebom-labs/bomhort/backend/internal/enrichment"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
)

//go:embed eol-map.json
var eolMap []byte // purl.Key() -> endoflife.date product

func main() {
	path := flag.String("sbom", "", "SBOM file (SPDX or CycloneDX JSON)")
	skip := flag.String("skip", "", "comma-separated sources to disable: depsdev,eol")
	flag.Parse()
	if err := run(*path, *skip); err != nil {
		log.Fatal(err)
	}
}

func run(path, skip string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	res, err := sbom.Parse(bytes.NewReader(data), path, hex.EncodeToString(sum[:]))
	if err != nil {
		return err
	}
	var products map[string]string
	if err := json.Unmarshal(eolMap, &products); err != nil {
		return err
	}
	purls := res.Packages.PackagePURLs
	start := time.Now().UTC()
	fmt.Printf("input %s\nsha256 %x\ntools %v\npackages %d\nrun %s\n",
		path, sum, res.SBOM.CreatorTools, len(purls), start.Format(time.RFC3339))

	dd, eol := newFetcher(), newFetcher() // one per source: a 429 blocks only that source
	sources := []enrichment.Source{
		enrichment.DepsDev{BaseURL: depsdev.DefaultBaseURL, F: dd},
		enrichment.EOL{BaseURL: "https://endoflife.date", Map: products, F: eol},
	}
	for i, name := range []string{"depsdev", "eol"} {
		if strings.Contains(","+skip+",", ","+name+",") {
			sources[i] = enrichment.Disabled{Source: sources[i]}
		}
	}
	mode := "online"
	if dd.Offline {
		mode = "ENRICH_OFFLINE=1"
	}
	title := fmt.Sprintf("phase 1: %s, measured by this probe on %s at %s", mode, path, start.Format(time.RFC3339))
	if err := phase(title, sources, purls, dd, eol); err != nil || dd.Offline {
		return err
	}

	later := start.Add(25 * time.Hour)
	for _, f := range []*enrichment.Fetcher{dd, eol} {
		f.Offline, f.Now = true, func() time.Time { return later }
	}
	if err := phase("phase 2 (simulated): same cache, offline, clock +25h", sources, purls, dd, eol); err != nil {
		return err
	}

	// Same deps.dev URLs and cache, but the transport answers every request
	// with a 429, so the expired answers from phase 1 come back stale.
	dd.Offline, dd.Client = false, &http.Client{Transport: always429{}}
	return phase("phase 3 (simulated): clock +25h, deps.dev answers 429 in-process", sources[:1], purls, dd)
}

// always429 is an http.RoundTripper that never touches the network.
type always429 struct{}

func (always429) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusTooManyRequests, Request: r, Body: http.NoBody,
		Header: http.Header{"Retry-After": {"120"}}}, nil
}

func newFetcher() *enrichment.Fetcher {
	f := enrichment.NewFetcher(24 * time.Hour)
	f.Offline = os.Getenv("ENRICH_OFFLINE") == "1"
	// Empty entries are ignored by the prefix matcher.
	f.PrivatePrefixes = strings.Split(os.Getenv("PRIVATE_PACKAGE_PREFIXES"), ",")
	return f
}

// phase asks every source about every purl and prints the coverage table
// with the number of HTTP requests the phase actually sent.
func phase(title string, sources []enrichment.Source, purls []string, fs ...*enrichment.Fetcher) error {
	sent := func() (n int) {
		for _, f := range fs {
			n += f.Requests()
		}
		return n
	}
	before := sent()
	var facts []enrichment.Fact
	for _, s := range sources {
		for _, p := range purls {
			facts = append(facts, s.Evaluate(context.Background(), p))
		}
	}
	fmt.Printf("\n== %s, HTTP requests sent: %d\n", title, sent()-before)
	if err := enrichment.Print(os.Stdout, enrichment.Coverage(facts), fs[0].Now()); err != nil {
		return err
	}
	details := map[string]int{} // why requests failed; details never name a package
	for _, f := range facts {
		if f.Detail != "" {
			details[f.Source+": "+f.Detail]++
		}
	}
	for d, n := range details {
		fmt.Printf("failed %dx %s\n", n, d)
	}
	return nil
}
