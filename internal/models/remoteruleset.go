package models

import (
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
)

// RemoteRuleset is a ruleset downloaded from URL, the file it is saved in, what the server said about it and how the last check went.
type RemoteRuleset struct {
	URL          string
	Key          string     // The saved file's name without its extension, to match it with the ruleset loaded from it.
	ETag         string     // What the server said identifies this copy; empty if it said nothing.
	LastModified string     // When the server said this copy last changed; empty if it said nothing.
	LastChecked  *time.Time // Nil until the first check.
	LastChanged  *time.Time // When the saved copy last changed; nil if there is none.
	Bytes        int64      // Size of the saved copy.
	Error        string     // Why the last check failed; empty after one that succeeded.
}

// Validate returns a fault.Invalid error unless the ruleset has a URL and a key.
func (r *RemoteRuleset) Validate() error {
	if r.URL == "" || r.Key == "" {
		return fault.Errorf(fault.Invalid, "remote ruleset needs a URL and a key")
	}

	return nil
}
