package enrichment

import (
	"strings"
	"testing"
	"time"
)

func TestCoverageCountsAndOldest(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	facts := []Fact{
		{Source: "deps.dev", Ecosystem: "npm", State: StateOK, Known: true, FetchedAt: t0.Add(time.Hour)},
		{Source: "deps.dev", Ecosystem: "npm", State: StateOK, Stale: true, FetchedAt: t0, Reason: ReasonOffline},
		{Source: "deps.dev", Ecosystem: "npm", State: StateNotEvaluated, Reason: ReasonPrivate},
		{Source: "deps.dev", State: StateNotEvaluated, Reason: ReasonNoPURL},
	}
	rows := Coverage(facts)
	if len(rows) != 2 || rows[0].Ecosystem != "none" || rows[0].NotEvaluated[ReasonNoPURL] != 1 {
		t.Fatalf("rows = %+v, want none row first", rows)
	}
	npm := rows[1]
	if npm.Total != 3 || npm.Known != 1 || npm.NoRecord != 1 || npm.Stale != 1 ||
		npm.NotEvaluated[ReasonPrivate] != 1 || !npm.Oldest.Equal(t0) {
		t.Fatalf("npm row = %+v", npm)
	}
	var b strings.Builder
	if err := Print(&b, rows, t0.Add(25*time.Hour)); err != nil || !strings.Contains(b.String(), "private=1") ||
		!strings.Contains(b.String(), "25h0m0s") {
		t.Fatalf("table:\n%s", b.String())
	}
}
