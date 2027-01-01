// Package limits holds every fixed cap on what silencio keeps, in one place, so no client, ruleset or load can exhaust memory or disk; each is enforced where its data is kept.
package limits

// Rulesets, which the admin chooses.
const (
	BlocklistEntries   = 10_000_000 // Host-list entries in all, about 160 MB kept and three times that while loading; the list that passes it, and every list after, is left out whole.
	RemoteRulesets     = 100        // URLs downloaded, so checking them all takes minutes, not hours.
	RemoteRulesetBytes = 256 << 20  // The largest download saved, room for lists of millions of sites.
	LocalRules         = 50_000     // Rules in all local rulesets, about 180 MB compiled: rules are written by hand, and lists of sites belong in host lists.
	SkippedLines       = 100        // Skipped lines a ruleset keeps to show, though it counts them all.
)

// What clients choose, or make up by forging addresses and names.
const (
	Devices                   = 10_000 // Devices the roster keeps before forgetting the least recently seen half.
	LimitedClients            = 10_000 // Clients the rate limiter tracks before forgetting idle ones.
	KeysPerHour               = 1_000  // Hosts, devices, rules that decide and rules that rewrite each hour stores, each: the first seen.
	SessionsPerUser           = 10     // Sign-ins a user may have at once; a new one ends the oldest.
	DNSAnswers                = 10_000 // Answers the DNS cache keeps.
	ResolvedHosts             = 10_000 // Intercepted hosts whose real addresses the resolver keeps.
	Leaves                    = 10_000 // Leaf certificates kept, so names made up below an intercepted domain can't use up memory.
	ProxyConnections          = 10_000 // Connections the proxy holds open at once; a new one past it is closed, as if the network failed.
	ProxyConnectionsPerClient = 1_000  // Of ProxyConnections, those one client may hold, so it takes ten to fill the proxy.
	DNSConnections            = 1_000  // TCP connections the DNS server holds at once, though most lookups use UDP; a new one past it is closed.
	DNSConnectionsPerClient   = 100    // Of DNSConnections, those one client may hold.
)

// Bodies and text.
const (
	RewriteBody             = 32 << 20  // The largest response body buffered for rewriting; a bigger one passes through untouched.
	RewriteBuffers          = 256 << 20 // Bytes all responses being rewritten hold at once, read and decoded; one that would pass it goes through untouched.
	RewriteBuffersPerClient = 64 << 20  // Of RewriteBuffers, what one client's responses may hold: two of the largest bodies, so it takes four to use it up.
	ProtobufDepth           = 64        // Nested messages a protobuf edit descends into.
	APIRequestBody          = 4 << 10   // The largest JSON body the API reads.
	LiveFeedEvents          = 2_000     // Events the live feed keeps, which a subscriber can replay or fall behind by.
	EventText               = 1024      // Bytes of an event's host, method, path, user agent or content type kept.
	CapturedBody            = 16 << 20  // The largest response saved for debugging; bigger ones pass through unsaved.
	CapturesPerName         = 100       // Responses saved under one name in the same millisecond.
)
