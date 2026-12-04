package apiserver

import (
	"github.com/technoamaniac/silencio/internal/transform"
	"github.com/technoamaniac/silencio/internal/transform/jsonbody"
	"github.com/technoamaniac/silencio/internal/transform/protobuf"
)

// builtinTransforms returns a registry with every transform type silencio ships with.
func builtinTransforms() *transform.Registry {
	r := transform.NewRegistry()
	protobuf.Register(r)
	jsonbody.Register(r)

	return r
}
