package dnsserver

import (
	"sync"

	"github.com/miekg/dns"
)

// flightKey identifies a question asked of the upstreams, over TCP or UDP as the client asked it.
type flightKey struct {
	cacheKey
	overTCP bool
}

// upstreamAnswer is what the upstreams answered: the reply and its cache entry, if it could be cached, or an error.
type upstreamAnswer struct {
	reply *dns.Msg // Shared by everyone who asked, so never modified.
	entry *cacheEntry
	err   error
}

// flight is a question being asked of the upstreams.
type flight struct {
	done   chan struct{} // Closed once answer is set.
	answer upstreamAnswer
}

// flights asks the upstreams once for a question however many clients ask it meanwhile, as dnsmasq does; its zero value is ready to use.
type flights struct {
	mu      sync.Mutex
	pending map[flightKey]*flight
}

// do returns what ask answers for key, calling it unless a call for key is running, which it waits for instead.
func (f *flights) do(key flightKey, ask func() upstreamAnswer) upstreamAnswer {
	f.mu.Lock()
	if running, ok := f.pending[key]; ok {
		f.mu.Unlock()
		<-running.done

		return running.answer
	}

	if f.pending == nil {
		f.pending = map[flightKey]*flight{}
	}

	mine := &flight{done: make(chan struct{})}
	f.pending[key] = mine
	f.mu.Unlock()

	mine.answer = ask()

	f.mu.Lock()
	delete(f.pending, key)
	f.mu.Unlock()
	close(mine.done)

	return mine.answer
}
