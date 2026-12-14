//go:build race

package app_test

// raceEnabled skips timing assertions: the race detector slows code down
// by an order of magnitude.
const raceEnabled = true
