// Package builtin lists every transform format silencio ships with.
package builtin

import (
	"github.com/technoamaniac/silencio/internal/transform"
	"github.com/technoamaniac/silencio/internal/transform/jsonbody"
	"github.com/technoamaniac/silencio/internal/transform/protobuf"
)

// Registry returns a registry with every transform format silencio ships with.
func Registry() *transform.Registry {
	r := transform.NewRegistry()
	protobuf.Register(r)
	jsonbody.Register(r)

	return r
}
