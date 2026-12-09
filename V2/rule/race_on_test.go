//go:build race

package rule

// The race detector adds allocations of its own.
const raceEnabled = true
