package enrichment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
)

// depsDevTypes are the purl types deps.dev serves (depsdev.extractPackage).
var depsDevTypes = map[string]bool{
	"maven": true, "pypi": true, "npm": true, "golang": true, "cargo": true, "nuget": true,
}

// DepsDev probes whether deps.dev has a record of a package. It reads no
// field of the answer: the request shape follows depsdev.defaultVersion.
type DepsDev struct {
	BaseURL string // depsdev.DefaultBaseURL, or an httptest server
	F       *Fetcher
}

func (DepsDev) Name() string { return "deps.dev" }

func (d DepsDev) Evaluate(ctx context.Context, s string) Fact {
	fact, p, ok := newFact(d.Name(), d.BaseURL, s)
	switch {
	case !ok:
		return fact.skip(ReasonNoPURL)
	case d.F.Private(s):
		return fact.skip(ReasonPrivate)
	case !depsDevTypes[p.Type]:
		return fact.skip(ReasonUnsupportedEcosystem)
	}
	pv, ok := depsdev.ExtractPackageVersion(s)
	if !ok {
		// ExtractPackageVersion also fails for a missing or placeholder
		// version ("unknown", "${project.version}"). If the name alone is
		// usable, the gap is the SBOM's version, not deps.dev: no_version.
		if _, named := depsdev.ExtractPackageVersion(withDummyVersion(s)); named {
			return fact.skip(ReasonNoVersion)
		}
		return fact.skip(ReasonNoPURL)
	}
	u := fmt.Sprintf("%s/v3/systems/%s/packages/%s",
		d.BaseURL, strings.ToLower(pv.System), url.PathEscape(pv.Name))
	return d.F.Probe(ctx, fact, u, depsDevDefinite)
}

// depsDevDefinite accepts a JSON 200, and a 404 only with deps.dev's own
// "package not found" body (checked 2026-12-13). A 404 from a proxy or a
// wrong path is therefore not cached as "no record".
func depsDevDefinite(status int, body []byte) bool {
	if status == http.StatusNotFound {
		return string(bytes.TrimSpace(body)) == "package not found"
	}
	return json.Valid(body)
}

// withDummyVersion replaces the version of purl s with "0" and keeps the
// name (the last "@" after the type, as in depsdev.extractPackage).
func withDummyVersion(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if at := strings.LastIndexByte(s, '@'); at > strings.IndexByte(s, '/') {
		s = s[:at]
	}
	return s + "@0"
}
