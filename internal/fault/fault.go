// Package fault gives errors a Kind that callers act on, as Upspin's errors package does.
package fault

import (
	"errors"
	"fmt"
)

// Kind says what went wrong in terms a caller can act on.
type Kind uint8

// The kinds; Internal is the zero value, so an error nobody classified is one.
const (
	Internal Kind = iota
	Invalid
	NotFound
	Conflict
	Unauthorized
	Limited
)

func (k Kind) String() string {
	switch k {
	case Invalid:
		return "invalid"
	case NotFound:
		return "not found"
	case Conflict:
		return "conflict"
	case Unauthorized:
		return "unauthorized"
	case Limited:
		return "limited"
	}

	return "internal"
}

// Error is an error with a Kind; its message is the wrapped error's.
type Error struct {
	Kind Kind
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }

func (e *Error) Unwrap() error { return e.Err }

// Errorf formats an error of the given kind; like fmt.Errorf, it wraps an error given with %w.
func Errorf(kind Kind, format string, args ...any) error {
	return &Error{Kind: kind, Err: fmt.Errorf(format, args...)}
}

// KindOf returns the kind of the first Error in err's chain, or Internal if there is none.
func KindOf(err error) Kind {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Kind
	}

	return Internal
}
