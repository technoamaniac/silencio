// Package auth says who is making a request: the edge puts a Caller in the request's context and services check it.
package auth

import (
	"context"

	"github.com/technoamaniac/silencio/internal/fault"
)

// ErrAdminRequired is what a caller who is not the admin gets back.
var ErrAdminRequired = fault.Errorf(fault.Unauthorized, "this needs the admin: sign in with the admin password and try again")

// Caller is whoever made the request.
type Caller interface {
	IsAdmin() bool
	GetSubject() string // Who the caller is: for a user, the username.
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
		return nil, fault.Errorf(fault.Unauthorized, "you are not signed in: sign in and try again")
	}

	return caller, nil
}

// RequireAdmin returns nil if ctx carries the admin, and a fault.Unauthorized error otherwise; it is how a service checks its caller.
func RequireAdmin(ctx context.Context) error {
	caller, err := GetCaller(ctx)
	if err != nil {
		return err
	}

	if !caller.IsAdmin() {
		return ErrAdminRequired
	}

	return nil
}
