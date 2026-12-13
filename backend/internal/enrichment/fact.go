// Package enrichment is a throwaway prototype for the coverage discussion in
// issue #837. For each package it asks an external source only one question,
// "can you evaluate this package at all?", and records the answer with a
// state, a reason and the time it was fetched. It computes no signal: no
// versions, EOL dates, deprecation, checksums or verdicts are kept or shown.
package enrichment

import (
	"context"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/purl"
)

// State says whether a source answered for a package.
type State string

const (
	StateOK           State = "ok"            // the source answered; Known says what
	StateNotEvaluated State = "not_evaluated" // no answer; Reason says why
)

// Reason explains a not_evaluated fact, or why a stale answer was served.
type Reason string

const (
	ReasonPrivate              Reason = "private"
	ReasonOffline              Reason = "offline"
	ReasonDisabled             Reason = "disabled"
	ReasonUnsupportedEcosystem Reason = "unsupported_ecosystem"
	ReasonNoPURL               Reason = "no_purl"
	ReasonNoVersion            Reason = "no_version"
	ReasonNoMapping            Reason = "no_mapping"
	ReasonRateLimited          Reason = "rate_limited"
	ReasonFailed               Reason = "failed"
)

// Fact is one source's answer about one package, with its provenance.
type Fact struct {
	Source, Endpoint   string    // which source, and where it was asked
	Subject, Ecosystem string    // the purl and its purl type
	Known              bool      // ok + false is a definite "no record" (HTTP 404)
	Stale              bool      // ok, but older than the TTL: the source could not be reached
	FetchedAt          time.Time // when the source gave this answer
	State              State
	Reason             Reason
	Detail             string // why a request failed, without the URL
}

// Source is an external source that can be asked about a purl.
type Source interface {
	Name() string
	Evaluate(ctx context.Context, purl string) Fact
}

// Disabled wraps a source the operator switched off. Every purl is reported
// as not evaluated, so a disabled source never looks like a clean result.
type Disabled struct{ Source }

func (d Disabled) Evaluate(_ context.Context, s string) Fact {
	f, _, _ := newFact(d.Name(), "", s)
	return f.skip(ReasonDisabled)
}

// newFact starts a fact for purl s and parses it.
func newFact(source, endpoint, s string) (Fact, purl.PURL, bool) {
	p, ok := purl.Parse(s)
	return Fact{Source: source, Endpoint: endpoint, Subject: s, Ecosystem: p.Type}, p, ok
}

func (f Fact) skip(r Reason) Fact {
	f.State, f.Reason = StateNotEvaluated, r
	return f
}
