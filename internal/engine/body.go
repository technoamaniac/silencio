package engine

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/technoamaniac/silencio/internal/limits"
)

// readDecodedBody returns resp's body with gzip undone, leaving resp able to forward its original body unchanged.
func readDecodedBody(resp *http.Response) ([]byte, error) {
	encoding := resp.Header.Get("Content-Encoding")
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
		return nil, fmt.Errorf("unsupported content-encoding %q", encoding)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, limits.RewriteBody+1))
	if err != nil || len(raw) > limits.RewriteBody {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		if err != nil {
			return nil, fmt.Errorf("reading body: %w", err)
		}

		return nil, fmt.Errorf("body larger than %d bytes", limits.RewriteBody)
	}

	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	if encoding != "gzip" {
		return raw, nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}

	body, err := io.ReadAll(io.LimitReader(gz, limits.RewriteBody+1))
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}

	if len(body) > limits.RewriteBody {
		return nil, fmt.Errorf("decoded body larger than %d bytes", limits.RewriteBody)
	}

	return body, nil
}

// setBody replaces resp's body with an uncompressed one and fixes the length headers.
func setBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
}
