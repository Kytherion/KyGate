package pipeline_test

// What a gateway holds at once: each key's requests in flight, capped by the
// policy (rate_limits concurrent_requests), the size of one request body,
// and the bytes of every body held together (OP-5).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kytherion/KyGate/internal/limits"
	"github.com/Kytherion/KyGate/internal/provider"
)

// stalled is an OpenAI-style provider that holds every call until released.
type stalled struct {
	calls   atomic.Int32
	release chan struct{}
	once    sync.Once
}

func (s *stalled) free() { s.once.Do(func() { close(s.release) }) }

func stallProvider(t *testing.T, h *harness) *stalled {
	t.Helper()
	s := &stalled{release: make(chan struct{})}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		s.calls.Add(1)
		select {
		case <-s.release:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"c","object":"chat.completion","model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(s.free) // before srv.Close
	h.g.Registry.Replace([]*provider.Connection{provider.NewConnection("openai", provider.OpenAI, srv.URL, "sk-1", "env")})
	return s
}

// send posts a chat request in the background; its status code arrives on
// the channel.
func (h *harness) send(key string, body any) <-chan int {
	b, _ := json.Marshal(body)
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", h.gw.URL+"/v1/chat/completions", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	return done
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 500 && !cond(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !cond() {
		t.Fatalf("timed out waiting: %s", what)
	}
}

func statusOf(t *testing.T, c <-chan int) int {
	t.Helper()
	select {
	case s := <-c:
		return s
	case <-time.After(10 * time.Second):
		t.Fatal("no answer")
		return 0
	}
}

// Past its concurrent_requests a key is refused with 429 before its body is
// read; another key is not, and a slot that frees is taken again.
func TestConcurrentRequestsPerKey(t *testing.T) {
	h := newHarness(t, budgetPolicy("rate_limits:\n  per_key: { concurrent_requests: 2 }\n"))
	up := stallProvider(t, h)
	a1, a2 := h.send(h.keyA, chat("first", false)), h.send(h.keyA, chat("second", false))
	waitUntil(t, "two calls in flight", func() bool { return up.calls.Load() == 2 })

	resp, body := h.post("/v1/chat/completions", h.keyA, chat("third", false))
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") != "1" || !strings.Contains(body, "already has 2 requests in flight") || !strings.Contains(body, "rate_limit_exceeded") {
		t.Fatalf("%d %q %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	if e := h.event(resp.Header.Get("X-KyGate-Request-Id")); e.Outcome != "rate_limited" {
		t.Fatalf("%+v", e)
	}
	b1 := h.send(h.keyB, chat("bob's", false))
	waitUntil(t, "bob's call: his key has its own count", func() bool { return up.calls.Load() == 3 })

	up.free()
	for _, c := range []<-chan int{a1, a2, b1} {
		if s := statusOf(t, c); s != 200 {
			t.Fatalf("held requests end normally: %d", s)
		}
	}
	if resp, _ := h.post("/v1/chat/completions", h.keyA, chat("fourth", false)); resp.StatusCode != 200 {
		t.Fatalf("slots freed: %d", resp.StatusCode)
	}
	if n := h.g.Limit.InFlight(); n != 0 {
		t.Fatalf("%d left in flight", n)
	}
}

// Monitor mode counts and refuses nothing.
func TestConcurrentRequestsMonitorMode(t *testing.T) {
	h := newHarness(t, strings.Replace(budgetPolicy("rate_limits:\n  per_key: { concurrent_requests: 1 }\n"), "mode: enforce", "mode: monitor", 1))
	up := stallProvider(t, h)
	first, second := h.send(h.keyA, chat("first", false)), h.send(h.keyA, chat("second", false))
	waitUntil(t, "both calls in flight", func() bool { return up.calls.Load() == 2 })
	up.free()
	if a, b := statusOf(t, first), statusOf(t, second); a != 200 || b != 200 {
		t.Fatalf("%d %d", a, b)
	}
}

// postUnknownLength sends a body without Content-Length, in chunks, as a
// streaming client may.
func (h *harness) postUnknownLength(key string, body any) (*http.Response, string) {
	h.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", h.gw.URL+"/v1/chat/completions", io.MultiReader(bytes.NewReader(b)))
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp, string(out)
}

// A body over the gateway's size limit is refused with 413, whether its
// length is declared or not.
func TestBodySizeLimit(t *testing.T) {
	h := newHarness(t, "")
	h.g.MaxBody = 2048
	big := chat("Please summarize: "+strings.Repeat("lorem ipsum ", 400), false)
	resp, body := h.post("/v1/chat/completions", h.keyA, big)
	if resp.StatusCode != 413 || !strings.Contains(body, "larger than 2048 bytes") || !strings.Contains(body, "request_too_large") {
		t.Fatalf("declared: %d %s", resp.StatusCode, body)
	}
	resp, body = h.postUnknownLength(h.keyA, big)
	if resp.StatusCode != 413 || !strings.Contains(body, "request_too_large") {
		t.Fatalf("unknown length: %d %s", resp.StatusCode, body)
	}
	if resp, _ := h.post("/v1/chat/completions", h.keyA, chat("A short one.", false)); resp.StatusCode != 200 {
		t.Fatalf("a body under the limit: %d", resp.StatusCode)
	}
	if e := h.event(resp.Header.Get("X-KyGate-Request-Id")); e.Outcome != "client_error" {
		t.Fatalf("%+v", e)
	}
}

// While held requests fill the body budget, a large body is refused with 503
// and Retry-After, declared or not, and a small one still passes. The bytes
// come back when the requests end.
func TestBodyBudget(t *testing.T) {
	h := newHarness(t, "")
	h.g.BodyBudget = limits.NewBytes(6000)
	up := stallProvider(t, h)
	held := h.send(h.keyA, chat("Held: "+strings.Repeat("a", 4000), false))
	waitUntil(t, "the held call", func() bool { return up.calls.Load() == 1 })
	if used := h.g.BodyBudget.Used(); used < 4000 {
		t.Fatalf("the held body's bytes are taken: %d", used)
	}

	large := chat("Large: "+strings.Repeat("b", 3000), false)
	for name, post := range map[string]func(string, any) (*http.Response, string){
		"declared": func(k string, b any) (*http.Response, string) { return h.post("/v1/chat/completions", k, b) },
		"unknown":  h.postUnknownLength,
	} {
		resp, body := post(h.keyB, large)
		if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "1" || !strings.Contains(body, "as many request bytes as it may") {
			t.Fatalf("%s: %d %q %s", name, resp.StatusCode, resp.Header.Get("Retry-After"), body)
		}
	}
	small := h.send(h.keyB, chat("Small.", false))
	waitUntil(t, "the small call", func() bool { return up.calls.Load() == 2 })

	up.free()
	if a, b := statusOf(t, held), statusOf(t, small); a != 200 || b != 200 {
		t.Fatalf("%d %d", a, b)
	}
	waitUntil(t, "every byte given back", func() bool { return h.g.BodyBudget.Used() == 0 })
	if resp, _ := h.post("/v1/chat/completions", h.keyB, large); resp.StatusCode != 200 {
		t.Fatalf("the large body fits now: %d", resp.StatusCode)
	}
}

// Whichever stage stops a request, everything it took is given back when it
// ends: the gateway's and the key's concurrency slots, its body's bytes, and
// its flight.
func TestEveryStopGivesBack(t *testing.T) {
	h := newHarness(t, budgetPolicy("rate_limits:\n  per_key: { concurrent_requests: 8 }\n"))
	resp, _ := h.post("/v1/chat/completions", h.keyA, chat("Remind Ana once.", false))
	if resp.StatusCode != 200 {
		t.Fatalf("answered: %d", resp.StatusCode)
	}
	keyID := h.event(resp.Header.Get("X-KyGate-Request-Id")).KeyID
	givenBack := func(stop string) {
		t.Helper()
		waitUntil(t, stop+": everything given back", func() bool {
			return h.g.Limit.InFlight() == 0 && h.g.KeysInFlight.Of(keyID) == 0 && h.g.BodyBudget.Used() == 0 && h.g.Flights.InFlight() == 0
		})
	}
	givenBack("answered")

	for _, c := range []struct {
		stop   string
		key    string
		body   any
		status int
	}{
		{"unknown key", "kg-unknown", chat("Remind Ana once.", false), 401},
		{"unreadable body", h.keyA, "not a request", 400},
		{"blocked", h.keyA, chat("Authenticate with "+testSecret, false), 403},
		{"cache hit", h.keyA, chat("Remind Ana once.", false), 200},
		{"stream", h.keyA, chat("Remind Bob once.", true), 200},
	} {
		if resp, body := h.post("/v1/chat/completions", c.key, c.body); resp.StatusCode != c.status {
			t.Fatalf("%s: %d %s", c.stop, resp.StatusCode, body)
		}
		givenBack(c.stop)
	}

	h.up.mu.Lock()
	h.up.failKeys["sk-openai-1"] = 400
	h.up.mu.Unlock()
	if resp, body := h.post("/v1/chat/completions", h.keyA, chat("Remind Carol once.", false)); resp.StatusCode != 400 {
		t.Fatalf("provider error: %d %s", resp.StatusCode, body)
	}
	givenBack("provider error")
}
