package domains

import (
	"cmp"
	"hash/maphash"
	"slices"
	"strings"

	"github.com/technoamaniac/silencio/internal/limits"
)

// Kind says what a Blocklist entry does to its name.
type Kind uint8

const (
	// BlockName blocks the name alone, as a hosts-file line or a plain domain does.
	BlockName Kind = iota + 1
	// BlockSubdomains blocks the name and its subdomains, as "||name^" does.
	BlockSubdomains
	// Allow keeps the name and its subdomains from being blocked, as "@@||name^" does.
	Allow
)

// Entry is a name a Blocklist lists, what it does, and the name of the list it came from.
type Entry struct {
	Name string
	Kind Kind
	List string
}

// Blocklist is an immutable set of names to block or allow, sized for lists of millions: it keeps a 64-bit hash of each name rather than the name, so ten million take 160 MB and a name not listed is taken for one less than once in 10^11 lookups.
type Blocklist struct {
	seed    maphash.Seed
	entries []entry  // Sorted by hash, then kind, one for each hash and kind: the earliest list's.
	lists   []string // Each list's name, by number.
}

// BlocklistBuilder collects the entries of a Blocklist, one list after another.
type BlocklistBuilder struct {
	seed    maphash.Seed
	entries []entry
	lists   []string
	start   int  // Where the list started last begins in entries.
	full    bool // Set once a list didn't fit, so no list after it is added either.
	max     int  // limits.BlocklistEntries, lower in tests.
}

// entry is one name's hash, what it does, and the number of its list; 16 bytes.
type entry struct {
	hash uint64
	list uint32
	kind Kind
}

// NewBlocklistBuilder returns an empty BlocklistBuilder.
func NewBlocklistBuilder() *BlocklistBuilder {
	return &BlocklistBuilder{seed: maphash.MakeSeed(), max: limits.BlocklistEntries}
}

// StartList starts a list, which Add and NameList then act on.
func (b *BlocklistBuilder) StartList() {
	b.lists = append(b.lists, "")
	b.start = len(b.entries)
}

// NameList sets the name that Find reports for the list started last.
func (b *BlocklistBuilder) NameList(name string) {
	b.lists[len(b.lists)-1] = name
}

// Add adds name, in lower case and without a trailing dot, to the list started last and returns true; once there would be more than limits.BlocklistEntries, it removes that list's entries instead and returns false, as it does for every list after.
func (b *BlocklistBuilder) Add(name string, kind Kind) bool {
	if !b.full && len(b.entries) == b.max {
		b.entries, b.full = b.entries[:b.start], true
	}

	if b.full {
		return false
	}

	name = strings.ToLower(strings.TrimSuffix(name, "."))
	b.entries = append(b.entries, entry{hash: maphash.String(b.seed, name), list: uint32(len(b.lists) - 1), kind: kind})

	return true
}

// Build returns the Blocklist of everything added, keeping only the earliest list's entry where lists repeat a name; b must not be used afterwards.
func (b *BlocklistBuilder) Build() *Blocklist {
	slices.SortFunc(b.entries, func(x, y entry) int {
		return cmp.Or(cmp.Compare(x.hash, y.hash), cmp.Compare(x.kind, y.kind), cmp.Compare(x.list, y.list))
	})
	entries := slices.CompactFunc(b.entries, func(x, y entry) bool { return x.hash == y.hash && x.kind == y.kind })

	// A copy frees the room repeated names left once they took most of it, as heavily overlapping lists do; otherwise it would cost more while loading than it saves.
	if cap(entries) > 2*len(entries) {
		entries = slices.Clone(entries)
	}

	return &Blocklist{seed: b.seed, entries: entries, lists: b.lists}
}

// Find returns the entry that decides name: one allowing it or a parent domain, otherwise the one blocking it or its nearest blocked parent; false when none lists it, and always on a nil Blocklist.
func (b *Blocklist) Find(name string) (Entry, bool) {
	if b == nil {
		return Entry{}, false
	}

	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if len(name) > maxNameLength {
		return Entry{}, false
	}

	var blocking Entry
	found := false
	for domain := name; ; {
		for _, e := range b.entriesFor(domain) {
			switch {
			case e.kind == Allow:
				return Entry{Name: domain, Kind: Allow, List: b.lists[e.list]}, true
			case !found && (e.kind == BlockSubdomains || domain == name):
				blocking, found = Entry{Name: domain, Kind: e.kind, List: b.lists[e.list]}, true
			}
		}

		_, parent, ok := strings.Cut(domain, ".")
		if !ok {
			return blocking, found
		}

		domain = parent
	}
}

// Len returns how many entries the Blocklist holds, counting a name once for each thing lists do to it.
func (b *Blocklist) Len() int {
	if b == nil {
		return 0
	}

	return len(b.entries)
}

// entriesFor returns the entries with name's hash.
func (b *Blocklist) entriesFor(name string) []entry {
	hash := maphash.String(b.seed, name)
	start, found := slices.BinarySearchFunc(b.entries, hash, func(e entry, hash uint64) int { return cmp.Compare(e.hash, hash) })
	if !found {
		return nil
	}

	end := start + 1
	for end < len(b.entries) && b.entries[end].hash == hash {
		end++
	}

	return b.entries[start:end]
}
