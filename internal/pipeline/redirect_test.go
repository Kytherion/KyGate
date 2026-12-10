package pipeline_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Kytherion/KyGate/internal/provider"
)

// A provider that answers with a redirect is not followed (AC-5): the
// address it names gets neither the key nor the prompt, the caller gets 502
// without the address, and the event says why.
func TestUpstreamRedirectIsNotFollowed(t *testing.T) {
	h := newHarness(t, "")
	var hits atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(elsewhere.Close)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		http.Redirect(w, r, elsewhere.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(up.Close)
	h.g.Registry.Replace([]*provider.Connection{provider.NewConnection("anthropic", provider.Anthropic, up.URL, "sk-ant-1", "env")})

	resp, body := h.post("/v1/messages", h.keyA, messages("What is the capital of Austria?", false))
	if resp.StatusCode != 502 || resp.Header.Get("Location") != "" || strings.Contains(body, elsewhere.URL) || !strings.Contains(body, "could not reach the model provider") {
		t.Fatalf("%d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect was followed %d times", n)
	}
	if e := h.event(resp.Header.Get("X-KyGate-Request-Id")); e.Outcome != "error" || !strings.Contains(e.Reason, "anthropic answered 307, a redirect") {
		t.Fatalf("%+v", e)
	}
}
