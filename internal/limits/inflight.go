package limits

// Two limits on what a gateway holds at once (OP-5, architecture §6.2,
// overload and abuse). InFlight counts each key's requests in flight, so that
// a policy can cap them (rate_limits.per_key.concurrent_requests); Bytes is a
// budget of request-body bytes held by every request together, so that large
// bodies cannot push a gateway out of memory, whatever the keys. Both live in
// the process: with several gateways (Team), each counts its own.

import (
	"errors"
	"io"
	"sync"
)

// InFlight counts requests in flight per key.
type InFlight struct {
	mu sync.Mutex
	n  map[string]int
}

// NewInFlight returns a counter with nothing in flight.
func NewInFlight() *InFlight { return &InFlight{n: map[string]int{}} }

// Acquire counts one request of key. With max > 0 it refuses (ok false) when
// the key already has max requests in flight, unless force is set (monitor
// mode: counted and allowed). Every request is counted, capped or not, so a
// cap added by a policy reload applies to the requests already running. The
// caller calls release once when the request ends; a refused request was not
// counted and its release does nothing.
func (f *InFlight) Acquire(key string, max int, force bool) (release func(), ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if max > 0 && f.n[key] >= max && !force {
		return func() {}, false
	}
	f.n[key]++
	var once sync.Once
	return func() { once.Do(func() { f.release(key) }) }, true
}

func (f *InFlight) release(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[key] <= 1 {
		delete(f.n, key) // the map holds only keys with requests in flight
		return
	}
	f.n[key]--
}

// Of is the number of requests of key in flight.
func (f *InFlight) Of(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n[key]
}

// ErrBodyBudget is returned by a HeldBody when the gateway already holds as
// many request-body bytes as its budget allows.
var ErrBodyBudget = errors.New("the gateway holds as many request bytes as it may")

// Bytes is a budget of bytes held at once.
type Bytes struct {
	mu        sync.Mutex
	max, used int64
}

// NewBytes returns a budget of max bytes.
func NewBytes(max int64) *Bytes { return &Bytes{max: max} }

// TryTake takes n bytes from the budget, or reports false when they do not fit.
func (b *Bytes) TryTake(n int64) bool {
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.max {
		return false
	}
	b.used += n
	return true
}

// Give returns n bytes to the budget.
func (b *Bytes) Give(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
}

// Used is the number of bytes taken.
func (b *Bytes) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// HeldBody is a request body whose bytes are taken from a budget as they are
// read, and held until Release, which the request calls when it ends: the
// decoded request lives that long.
type HeldBody struct {
	io.ReadCloser
	b          *Bytes
	read, held int64
	refused    bool
}

// Hold wraps a request body. A declared length (Content-Length, when it is
// known) is taken at once, so a request that does not fit is refused before
// any of its body is read; a body of unknown length is taken as it arrives.
func Hold(body io.ReadCloser, b *Bytes, declared int64) (*HeldBody, error) {
	h := &HeldBody{ReadCloser: body, b: b}
	if declared > 0 {
		if !b.TryTake(declared) {
			return h, ErrBodyBudget
		}
		h.held = declared
	}
	return h, nil
}

// Read reads from the body, taking from the budget what goes past the bytes
// already held. Bytes that do not fit are never handed on, and every later
// read fails too, so a refused body cannot be decoded from what came before.
func (h *HeldBody) Read(p []byte) (int, error) {
	if h.refused {
		return 0, ErrBodyBudget
	}
	n, err := h.ReadCloser.Read(p)
	h.read += int64(n)
	if extra := h.read - h.held; extra > 0 {
		if !h.b.TryTake(extra) {
			h.refused = true
			return 0, ErrBodyBudget
		}
		h.held += extra
	}
	return n, err
}

// Release gives the bytes held back to the budget. It may be called more
// than once.
func (h *HeldBody) Release() {
	h.b.Give(h.held)
	h.held = 0
}
