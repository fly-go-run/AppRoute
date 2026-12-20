//go:build !approute_rust

package rule

const rustKeywords = false

type keywordIndex struct{}

func indexKeywords([]slowRule) *keywordIndex { return nil }
func (*keywordIndex) next(string, int) int   { return -1 }
