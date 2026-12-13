package enrichment

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

// EOL probes whether endoflife.date has a product for a package. Only
// packages listed in Map (purl.Key() -> product) are asked: which package
// maps to which product is an open design question, so the mapping is
// explicit data and everything else is reported as no_mapping.
type EOL struct {
	BaseURL string
	Map     map[string]string
	F       *Fetcher
}

func (EOL) Name() string { return "endoflife.date" }

func (e EOL) Evaluate(ctx context.Context, s string) Fact {
	fact, p, ok := newFact(e.Name(), e.BaseURL, s)
	if !ok {
		return fact.skip(ReasonNoPURL)
	}
	if e.F.Private(s) {
		return fact.skip(ReasonPrivate)
	}
	product, ok := e.Map[p.Key()]
	if !ok {
		return fact.skip(ReasonNoMapping)
	}
	u := e.BaseURL + "/api/v1/products/" + url.PathEscape(product)
	return e.F.Probe(ctx, fact, u, eolDefinite)
}

// eolDefinite accepts only a JSON 200. endoflife.date answers an unknown
// product with its site-wide HTML 404 page (checked 2026-12-13), the same
// page a wrong path gets, so a 404 there is never a definite answer.
func eolDefinite(status int, body []byte) bool {
	return status == http.StatusOK && json.Valid(body)
}
