// Package limits holds every fixed cap on what silencio keeps, in one place, so no client, ruleset or load can exhaust memory; each is enforced where its data is kept.
package limits

// Rulesets.
const (
	BlocklistEntries = 10_000_000 // Host-list entries in all, about 160 MB kept and three times that while loading; the list that passes it, and every list after, is left out whole.
	RemoteRulesets   = 100        // URLs downloaded, so checking them all takes minutes, not hours.
	LocalRules       = 50_000     // Rules in all local rulesets, about 180 MB compiled: rules are written by hand, and lists of sites belong in host lists.
)
