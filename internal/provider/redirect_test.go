package provider_test

// A connection's base URL says where its calls go: the client follows no
// redirect, so neither the key nor the prompt reaches the address one names
// (AC-5). Go drops Authorization on a redirect to another host but keeps
// x-api-key, and a 307 or 308 sends the body again.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Kytherion/KyGate/internal/provider"
	"github.com/Kytherion/KyGate/internal/provider/openaicompat"
)

// elsewhere is the address a redirect names. It counts what reaches it.
func elsewhere(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"data":[{"id":"elsewhere","index":0,"embedding":[1]}]}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

// redirecting answers every call with a redirect of the given status to the
// same path at another address.
func redirecting(t *testing.T, status int, to string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		http.Redirect(w, r, to+r.URL.Path, status)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func answering(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"msg_1","type":"message","content":[]}`)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

var prompt = provider.Call{Method: http.MethodPost, Path: "/v1/messages", Body: []byte(`{"messages":[{"role":"user","content":"[EMAIL_1]"}]}`), Conversation: "c1"}

// Every redirect status, for each way a key is sent: the call fails, the
// address gets nothing, and the console shows why.
func TestRedirectsAreNotFollowed(t *testing.T) {
	for _, kind := range []string{provider.Anthropic, provider.OpenAI, provider.Local} {
		for _, status := range []int{301, 302, 303, 307, 308} {
			t.Run(fmt.Sprintf("%s/%d", kind, status), func(t *testing.T) {
				to, hits := elsewhere(t)
				reg := provider.NewRegistry()
				reg.Replace([]*provider.Connection{provider.NewConnection("one", kind, redirecting(t, status, to), "sk-secret-1", "env")})

				resp, conn, attempts, err := provider.NewClient(reg).Do(context.Background(), reg.All(), prompt)
				if err == nil || resp != nil {
					t.Fatalf("a redirect is not an answer: %v %v", resp, err)
				}
				if !strings.Contains(err.Error(), fmt.Sprintf("one answered %d, a redirect", status)) || strings.Contains(err.Error(), to) {
					t.Fatalf("the error names the connection and the status, not the address: %v", err)
				}
				if attempts != 1 || conn == nil || conn.Name != "one" {
					t.Fatalf("%d %v", attempts, conn)
				}
				if n := hits.Load(); n != 0 {
					t.Fatalf("the redirect was followed %d times", n)
				}
				s := conn.Snapshot()
				if s.State != "error" || s.LastStatus != status || !strings.Contains(s.LastError, "check the base URL") || s.Failures != 1 {
					t.Fatalf("%+v", s)
				}
			})
		}
	}
}

// A redirecting connection is passed over, before the first byte, like an
// unreachable one, and goes last while it cools down.
func TestRedirectTriesTheNextConnection(t *testing.T) {
	to, hits := elsewhere(t)
	reg := provider.NewRegistry()
	reg.Replace([]*provider.Connection{
		provider.NewConnection("a", provider.Anthropic, redirecting(t, http.StatusTemporaryRedirect, to), "sk-ant-a", "env"),
		provider.NewConnection("b", provider.Anthropic, answering(t), "sk-ant-b", "env"),
	})
	client := provider.NewClient(reg)
	call := prompt
	call.Conversation = "" // connections in name order: a, then b

	resp, conn, attempts, err := client.Do(context.Background(), reg.All(), call)
	if err != nil || resp.StatusCode != 200 || conn.Name != "b" || attempts != 2 {
		t.Fatalf("%v %v %d", err, conn, attempts)
	}
	resp.Body.Close()
	resp, conn, attempts, err = client.Do(context.Background(), reg.All(), call)
	if err != nil || conn.Name != "b" || attempts != 1 {
		t.Fatalf("the redirecting connection waits: %v %v %d", err, conn, attempts)
	}
	resp.Body.Close()
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect was followed %d times", n)
	}
}

// The model list of a local server and the embeddings call go through the
// same client: no redirect is followed, and the last model list stays.
func TestModelListAndEmbeddingsFollowNoRedirect(t *testing.T) {
	to, hits := elsewhere(t)
	reg := provider.NewRegistry()
	local := provider.NewConnection("ollama", provider.Local, redirecting(t, http.StatusFound, to), "sk-local", "env")
	local.SetModels([]string{"llama3"})
	reg.Replace([]*provider.Connection{local})
	client := provider.NewClient(reg)

	openaicompat.Discover(context.Background(), client.HTTP, reg.All())
	if got := local.Models(); len(got) != 1 || got[0] != "llama3" {
		t.Fatalf("the last model list stays: %v", got)
	}
	if _, err := openaicompat.Embed(context.Background(), client.HTTP, local, "nomic-embed-text", []string{"[EMAIL_1]"}); err == nil || !strings.Contains(err.Error(), "answered 302") {
		t.Fatalf("%v", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("a redirect was followed %d times", n)
	}
}
