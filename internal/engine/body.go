package engine

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"

	"github.com/technoamaniac/silencio/internal/limits"
)

// errNoRoom stops buffering a response once the responses being rewritten hold all the bytes their Budget allows.
var errNoRoom = errors.New("responses being rewritten hold all the memory they may")

// Budget caps the bytes that responses being rewritten hold at once, read and decoded, so many large ones together can't exhaust memory; it is safe for concurrent use.
type Budget struct {
	size  int64
	used  atomic.Int64
	whole *Budget // A larger Budget this one is a share of, which its bytes count against too.
}

// NewBudget returns a Budget of size bytes that is a share of whole, which may be nil.
func NewBudget(size int64, whole *Budget) *Budget {
	return &Budget{size: size, whole: whole}
}

// add counts n bytes more held, or fewer if n is negative, in b and every budget it is a share of, and reports whether all still have room.
func (b *Budget) add(n int64) bool {
	fits := true
	for ; b != nil; b = b.whole {
		if b.used.Add(n) > b.size {
			fits = false
		}
	}

	return fits
}

// budgetReader counts what it reads into taken and the Budget, failing once a Budget is used up, though it still returns the bytes read.
type budgetReader struct {
	r      io.Reader
	budget *Budget
	taken  *int64
}

func (br budgetReader) Read(p []byte) (int, error) {
	n, err := br.r.Read(p)
	*br.taken += int64(n)
	if !br.budget.add(int64(n)) {
		return n, errNoRoom
	}

	return n, err
}

// heldBody is a response body that gives back what its response took from a Budget when first closed.
type heldBody struct {
	io.ReadCloser
	budget *Budget
	taken  atomic.Int64
}

func (b *heldBody) Close() error {
	b.budget.add(-b.taken.Swap(0))

	return b.ReadCloser.Close()
}

// readDecodedBody returns resp's body with gzip undone, and the bytes read and decoded, taken from budget until holdBody gives them back, leaving resp able to forward its original body unchanged.
func readDecodedBody(resp *http.Response, budget *Budget) ([]byte, int64, error) {
	encoding := resp.Header.Get("Content-Encoding")
	if encoding != "" && encoding != "identity" && encoding != "gzip" {
		return nil, 0, fmt.Errorf("unsupported content-encoding %q", encoding)
	}

	var taken int64
	raw, err := io.ReadAll(io.LimitReader(budgetReader{r: resp.Body, budget: budget, taken: &taken}, limits.RewriteBody+1))
	if err != nil || len(raw) > limits.RewriteBody {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(raw), resp.Body), resp.Body}
		if err != nil {
			return nil, taken, fmt.Errorf("reading body: %w", err)
		}

		return nil, taken, fmt.Errorf("body larger than %d bytes", limits.RewriteBody)
	}

	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(raw))
	if encoding != "gzip" {
		return raw, taken, nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, taken, fmt.Errorf("gzip: %w", err)
	}

	body, err := io.ReadAll(io.LimitReader(budgetReader{r: gz, budget: budget, taken: &taken}, limits.RewriteBody+1))
	if err != nil {
		return nil, taken, fmt.Errorf("gzip: %w", err)
	}

	if len(body) > limits.RewriteBody {
		return nil, taken, fmt.Errorf("decoded body larger than %d bytes", limits.RewriteBody)
	}

	return body, taken, nil
}

// holdBody makes closing resp's body give back the taken bytes to budget, so they count until the response has been forwarded.
func holdBody(resp *http.Response, budget *Budget, taken int64) {
	if taken == 0 {
		return
	}

	held := &heldBody{ReadCloser: resp.Body, budget: budget}
	held.taken.Store(taken)
	resp.Body = held
}

// setBody replaces resp's body with an uncompressed one and fixes the length headers.
func setBody(resp *http.Response, body []byte) {
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Del("Content-Encoding")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
}
