package activity

import "sync"

// ring keeps the latest backlogSize events, event n in slot (n-1) % backlogSize, each slot behind its own lock so recorders only meet when it wraps; its zero value is empty and ready to use.
type ring struct {
	slots [backlogSize]slot
}

// slot is one place in the ring.
type slot struct {
	mu    sync.Mutex
	id    int64 // The id of the event held, 0 for none.
	event Event
}

// store keeps event in its slot, unless a recorder a whole ring ahead has filled it already.
func (r *ring) store(event Event) {
	s := r.slot(event.ID)
	s.mu.Lock()
	defer s.mu.Unlock()

	if event.ID > s.id {
		s.id, s.event = event.ID, event
	}
}

// load returns the event numbered id, and false if its slot holds another: one not stored yet, or one that has overwritten it.
func (r *ring) load(id int64) (Event, bool) {
	s := r.slot(id)
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.event, s.id == id
}

func (r *ring) slot(id int64) *slot {
	return &r.slots[(id-1)%backlogSize]
}
