package enrichment

import (
	"context"
	"net/http"
	"testing"
)

// The reason order is part of the contract: no_purl, private, unsupported
// ecosystem, no_version, then a request with the name path-escaped.
func TestDepsDevReasons(t *testing.T) {
	f, _ := fetcher()
	f.PrivatePrefixes = []string{"pkg:golang/corp.example", "pkg:apk/corp"}
	s := stub(t, okReply)
	d := DepsDev{BaseURL: s.URL, F: f}
	for purl, want := range map[string]Reason{
		"":                                          ReasonNoPURL,
		"pkg:golang/corp.example/app@v1.0.0":        ReasonPrivate,
		"pkg:apk/corp/tool@1.0":                     ReasonPrivate, // private wins over unsupported
		"pkg:apk/alpine/musl@1.2.5-r3":              ReasonUnsupportedEcosystem,
		"pkg:npm/lodash":                            ReasonNoVersion,
		"pkg:npm/%40types/node":                     ReasonNoVersion,
		"pkg:npm/@types/node@unknown":               ReasonNoVersion, // scope "@" is not a version
		"pkg:maven/org.x/y@unknown":                 ReasonNoVersion, // placeholder versions
		"pkg:maven/org.x/y@${project.version}":      ReasonNoVersion,
		"pkg:npm/bad..name@1.0.0":                   ReasonNoPURL, // name deps.dev cannot take
		"pkg:golang/github.com/spf13/cobra@v1.10.2": "",
	} {
		if got := d.Evaluate(context.Background(), purl); got.Reason != want || got.Source != "deps.dev" {
			t.Errorf("%q: got %+v, want reason %q", purl, got, want)
		}
	}
	if s.calls() != 1 || s.paths[0] != "/v3/systems/go/packages/github.com%2Fspf13%2Fcobra" {
		t.Fatalf("paths = %v, want one escaped cobra request", s.paths)
	}
}

// deps.dev's own 404 body is a definite "no record"; any other 404 is not.
func TestDepsDev404Shape(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, reply{code: http.StatusNotFound, body: "package not found\n"},
		reply{code: http.StatusNotFound, body: "<html>proxy</html>"})
	d := DepsDev{BaseURL: s.URL, F: f}
	if got := d.Evaluate(context.Background(), "pkg:npm/a@1.0.0"); got.State != StateOK || got.Known {
		t.Fatalf("deps.dev 404: got %+v, want ok no-record", got)
	}
	if got := d.Evaluate(context.Background(), "pkg:npm/b@1.0.0"); got.Reason != ReasonFailed {
		t.Fatalf("other 404: got %+v, want failed", got)
	}
}

func TestEOLMappingAndDisabled(t *testing.T) {
	f, _ := fetcher()
	s := stub(t, reply{code: http.StatusNotFound, body: "<html>Page not Found</html>"}, okReply)
	f.PrivatePrefixes = []string{"pkg:npm/corp"}
	e := EOL{BaseURL: s.URL, Map: map[string]string{"golang/stdlib": "go"}, F: f}
	ctx := context.Background()
	if got := e.Evaluate(ctx, "pkg:npm/corp/app@1.0.0"); got.Reason != ReasonPrivate {
		t.Fatalf("private: got %+v, want private before no_mapping", got)
	}
	if got := e.Evaluate(ctx, "pkg:npm/lodash@4.17.21"); got.Reason != ReasonNoMapping || s.calls() != 0 {
		t.Fatalf("unmapped: got %+v after %d calls, want no_mapping and no call", got, s.calls())
	}
	if got := (Disabled{e}).Evaluate(ctx, "pkg:golang/stdlib@1.24.1"); got.Reason != ReasonDisabled || s.calls() != 0 {
		t.Fatalf("disabled: got %+v after %d calls, want disabled and no call", got, s.calls())
	}
	// endoflife.date's 404 is its site-wide HTML page: never a definite answer.
	if got := e.Evaluate(ctx, "pkg:golang/stdlib@1.24.1"); got.Reason != ReasonFailed || s.paths[0] != "/api/v1/products/go" {
		t.Fatalf("mapped 404: got %+v via %v, want failed from /api/v1/products/go", got, s.paths)
	}
	if got := e.Evaluate(ctx, "pkg:golang/stdlib@1.24.1"); got.State != StateOK || !got.Known || s.calls() != 2 {
		t.Fatalf("mapped 200: got %+v after %d calls, want known after 2", got, s.calls())
	}
}
