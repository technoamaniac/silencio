// Package rule defines a filtering rule: which requests it matches and what it does to them.
package rule

import (
	"context"
	"fmt"
	"net/http"
)

// Rule is one parsed line of a ruleset.
type Rule struct {
	Ruleset   string
	Line      int    // Where the rule is in its ruleset, counting from 1.
	Text      string // The line as written, used in logs.
	Host      string // Host from a "||host" anchor; empty when the rule has none.
	HostOnly  bool   // The pattern is just "||Host^", so it matches every request to Host and its subdomains.
	Match     Match
	Action    Action
	Transform Transform // Required when Action is Rewrite, nil otherwise.
}

// Action is what a Rule does to a matching request.
type Action int

const (
	// Allow forwards the request untouched despite blocking rules; it is written as an "@@" exception.
	Allow Action = iota
	// Block answers locally with an empty response; it is written with "$redirect=nooptext".
	Block
	// Abort drops the connection so the client sees a network error, as a browser does for a blocked request.
	Abort
	// Rewrite forwards the request and passes the response body through the Transform.
	Rewrite
)

// String returns the action's name as used in logs.
func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Block:
		return "block"
	case Abort:
		return "abort"
	case Rewrite:
		return "rewrite"
	default:
		return fmt.Sprintf("Action(%d)", int(a))
	}
}

// Transform edits a decoded response body and must be safe for concurrent use.
type Transform interface {
	Apply(ctx context.Context, req *http.Request, body []byte) (Result, error)
}

// Result is a Transform's output; the zero Result means nothing was removed and the original body is kept.
type Result struct {
	Body    []byte
	Removed int
}
