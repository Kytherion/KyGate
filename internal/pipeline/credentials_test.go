package pipeline_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kytherion/KyGate/internal/provider"
)

// When the provider refuses KyGate's own key (401, 403), the caller gets a
// KyGate error, 502: the provider's body can quote part of that key, and the
// caller's key is not the one at fault. The event keeps the provider's error
// type and code, never its message.
func TestProviderRefusesKyGatesKey(t *testing.T) {
	refusals := map[int]string{
		401: `{"error":{"message":"Incorrect API key provided: sk-proj-****wxyz. You can find your API key at https://platform.openai.com/account/api-keys.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`,
		403: `{"type":"error","error":{"type":"permission_error","message":"Your API key sk-ant-…wxyz does not have permission to use the specified resource."}}`,
	}
	for status, refusal := range refusals {
		for _, stream := range []bool{false, true} {
			h := newHarness(t, "")
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				io.WriteString(w, refusal)
			}))
			t.Cleanup(up.Close)
			h.g.Registry.Replace([]*provider.Connection{
				provider.NewConnection("openai", provider.OpenAI, up.URL, "sk-proj-abcdwxyz", "env"),
				provider.NewConnection("anthropic", provider.Anthropic, up.URL, "sk-ant-abcdwxyz", "env"),
			})
			for _, call := range []struct{ path string }{{"/v1/chat/completions"}, {"/v1/messages"}} {
				body := chat("What is the capital of Austria?", stream)
				if call.path == "/v1/messages" {
					body = messages("What is the capital of Austria?", stream)
				}
				resp, out := h.post(call.path, h.keyA, body)
				if resp.StatusCode != 502 || !strings.Contains(out, "refused the credentials KyGate uses") || strings.Contains(out, "wxyz") || strings.Contains(out, "Incorrect API key") {
					t.Fatalf("%d %s stream=%v: %d %s", status, call.path, stream, resp.StatusCode, out)
				}
				e := h.event(resp.Header.Get("X-KyGate-Request-Id"))
				if e.Outcome != "error" || e.Status != 502 || strings.Contains(e.Reason, "wxyz") {
					t.Fatalf("%+v", e)
				}
				want := map[int]string{401: "the provider answered 401, type invalid_request_error, code invalid_api_key", 403: "the provider answered 403, type permission_error"}[status]
				if e.Reason != want {
					t.Fatalf("reason %q, want %q", e.Reason, want)
				}
			}
		}
	}
}
