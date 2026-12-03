// Package auth says who is making a request: the edge puts a Caller in the request's context and services check it.
package auth

import (
	"context"

	"github.com/technoamaniac/silencio/internal/fault"
)

// Caller is whoever made the request.
type Caller interface {
	IsAdmin() bool
}

type callerKey struct{}

// WithCaller returns a context that carries caller.
func WithCaller(ctx context.Context, caller Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, caller)
}

// GetCaller returns the caller ctx carries, or a fault.Unauthorized error if it carries none.
func GetCaller(ctx context.Context) (Caller, error) {
	caller, ok := ctx.Value(callerKey{}).(Caller)
	if !ok {
		return nil, fault.Errorf(fault.Unauthorized, "sign-in required")
	}

	return caller, nil
}
