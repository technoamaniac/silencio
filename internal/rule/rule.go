// Package rule defines a filtering rule: which requests it matches and what it does to them.
package rule

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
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
	// DNSRewrite is set on $dnsrewrite rules, which act at DNS alone: where a Redirect sends lookups, or empty on an exception that turns redirects off.
	DNSRewrite *DNSRewrite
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
	// Redirect answers lookups of the rule's host with its DNSRewrite instead of the real address; it is written with "$dnsrewrite".
	Redirect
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
	case Redirect:
		return "redirect"
	default:
		return fmt.Sprintf("Action(%d)", int(a))
	}
}

// DNSRewrite is where a $dnsrewrite rule sends lookups: to another name, answered as a CNAME to it, or to an address.
type DNSRewrite struct {
	Name string // Lowercase, with no final dot.
	Addr netip.Addr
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
