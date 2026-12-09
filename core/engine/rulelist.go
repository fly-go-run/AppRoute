package engine

import (
	V2S "github.com/fly-go-run/AppRoute/V2/ruleset"
	"strings"
)

var errListMixed = V2S.ErrMixedPolicies

type ListReport = V2S.ListReport

func AnalyzeList(text string) ListReport { return V2S.Analyze(strings.TrimPrefix(text, "\ufeff")) }
