package provider_test

// The provider client: which key a call goes to, what it does when one
// fails, and what it sends (AC-5, architecture §3.7, invariant 10).

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Kytherion/KyGate/internal/provider"
	"github.com/Kytherion/KyGate/internal/provider/anthropic"
	"github.com/Kytherion/KyGate/internal/provider/openai"
)

// upstream answers each key with the status set for it (200 otherwise), and
// records the headers of every call.
type upstream struct {
	mu      sync.Mutex
	status  map[string]int
	headers []http.Header
	srv     *httptest.Server
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{status: map[string]int{}}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		key := r.Header.Get("X-Api-Key")
		if key == "" {
			key = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		u.mu.Lock()
		u.headers = append(u.headers, r.Header.Clone())
		st := u.status[key]
		u.mu.Unlock()
		if st == 0 {
			st = 200
		}
		w.WriteHeader(st)
		io.WriteString(w, `{"key":"`+key+`"}`)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) set(key string, status int) {
	u.mu.Lock()
	u.status[key] = status
	u.mu.Unlock()
}

func keyOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	_, k, _ := strings.Cut(string(b), `"key":"`)
	return strings.TrimSuffix(k, `"}`)
}

func registry(conns ...*provider.Connection) *provider.Registry {
	r := provider.NewRegistry()
	r.Replace(conns)
	return r
}

// A conversation stays on the key that served its first turn; new
// conversations are spread over the keys, the same conversation always the
// same way; a key cooling down after a failure goes last.
func TestOrder(t *testing.T) {
	a, b, c := provider.NewConnection("a", provider.Anthropic, "", "k-a", "env"), provider.NewConnection("b", provider.Anthropic, "", "k-b", "env"), provider.NewConnection("c", provider.Anthropic, "", "k-c", "env")
	reg := registry(a, b, c)
	pool := reg.All()
	names := func(cs []*provider.Connection) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.Name)
		}
		return strings.Join(s, ",")
	}
	if got := names(reg.Order(pool, "")); got != "a,b,c" {
		t.Fatalf("no conversation: %s", got)
	}
	first := map[string]bool{}
	for i := 0; i < 30; i++ {
		conv := string(rune('A' + i))
		o := names(reg.Order(pool, conv))
		if again := names(reg.Order(pool, conv)); again != o {
			t.Fatalf("conversation %s: %s, then %s", conv, o, again)
		}
		first[o[:1]] = true
	}
	if len(first) != 3 {
		t.Fatalf("new conversations start on every key: %v", first)
	}
	reg.Pin("conv-1", "c")
	if got := names(reg.Order(pool, "conv-1")); !strings.HasPrefix(got, "c,") {
		t.Fatalf("a pinned conversation: %s", got)
	}
	if got := reg.Order(pool[:1], "conv-1"); len(got) != 1 || got[0] != a {
		t.Fatal("a pool of one is itself")
	}
}

// A retryable failure (429, 401, 403, 5xx, an unreachable server) moves to
// the next key before any byte reaches the caller; a refused request (400)
// does not; with every key failing, the last answer is returned. The key
// that answered is pinned for the conversation, and each key's state says
// what happened to it.
func TestDoFailsOverBeforeTheFirstByte(t *testing.T) {
	up := newUpstream(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	a := provider.NewConnection("a", provider.Anthropic, up.srv.URL, "k-a", "env")
	b := provider.NewConnection("b", provider.Anthropic, up.srv.URL, "k-b", "env")
	gone := provider.NewConnection("0-gone", provider.Anthropic, deadURL, "k-gone", "env")
	reg := registry(a, b, gone)
	client := provider.NewClient(reg)
	call := provider.Call{Method: http.MethodPost, Path: "/v1/messages", Body: []byte(`{}`), Conversation: ""}
	ctx := context.Background()

	for status, state := range map[int]string{429: "rate_limited", 401: "rejected", 403: "rejected", 500: "error", 529: "error"} {
		up.set("k-a", status)
		resp, conn, attempts, err := client.Do(ctx, []*provider.Connection{a, b}, call)
		if err != nil || conn != b || attempts != 2 || keyOf(t, resp) != "k-b" {
			t.Fatalf("%d: %v %v %d", status, err, conn, attempts)
		}
		if s := a.Snapshot(); s.State != state || s.LastStatus != status {
			t.Fatalf("%d: %+v", status, s)
		}
		// A fresh key a, not cooling down (Replace would keep this one's state).
		a = provider.NewConnection("a", provider.Anthropic, up.srv.URL, "k-a", "env")
	}

	up.set("k-a", 400)
	resp, conn, attempts, err := client.Do(ctx, []*provider.Connection{a, b}, call)
	if err != nil || conn != a || attempts != 1 || resp.StatusCode != 400 {
		t.Fatalf("a refused request is the caller's: %v %v %d", err, conn, attempts)
	}
	resp.Body.Close()

	up.set("k-a", 429)
	up.set("k-b", 503)
	resp, conn, attempts, err = client.Do(ctx, []*provider.Connection{a, b}, call)
	if err != nil || conn != b || attempts != 2 || resp.StatusCode != 503 {
		t.Fatalf("every key failed: the last answer: %v %v %d", err, conn, attempts)
	}
	resp.Body.Close()

	up.set("k-a", 0)
	resp, conn, attempts, err = client.Do(ctx, []*provider.Connection{gone, a}, provider.Call{Method: http.MethodPost, Path: "/v1/messages", Conversation: "conv"})
	if err != nil || conn != a || attempts != 2 {
		t.Fatalf("an unreachable key: %v %v %d", err, conn, attempts)
	}
	resp.Body.Close()
	if s := gone.Snapshot(); s.State != "unreachable" || s.Failures != 1 {
		t.Fatalf("%+v", s)
	}
	if o := reg.Order([]*provider.Connection{b, a}, "conv"); o[0] != a {
		t.Fatalf("the key that answered is pinned: %s first", o[0].Name)
	}

	if _, _, _, err := client.Do(ctx, []*provider.Connection{gone}, call); err == nil || !strings.Contains(err.Error(), "every connection failed") {
		t.Fatalf("no key reachable: %v", err)
	}
	if _, _, _, err := client.Do(ctx, nil, call); !errors.Is(err, provider.ErrNoConnection) {
		t.Fatalf("no connection: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, _, err := client.Do(canceled, []*provider.Connection{a}, call); !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that left: %v", err)
	}
}

// The provider key comes from the connection, in the provider's header; a
// key a client sent is never forwarded, and nor is any other credential.
func TestKeysComeFromTheConnection(t *testing.T) {
	up := newUpstream(t)
	in := http.Header{}
	for k, v := range map[string]string{"Authorization": "Bearer kg-virtual", "X-Api-Key": "kg-virtual", "Cookie": "s=1", "X-KyGate-User": "tok",
		"Anthropic-Version": "2023-06-01", "Anthropic-Beta": "tools-2024", "OpenAI-Beta": "assistants=v2", "Accept": "text/event-stream", "Host": "evil"} {
		in.Set(k, v)
	}
	for _, tc := range []struct {
		conn   *provider.Connection
		fwd    http.Header
		header string
		want   string
	}{
		{provider.NewConnection("ant", provider.Anthropic, up.srv.URL, "sk-ant-real", "env"), anthropic.ForwardHeaders(in), "X-Api-Key", "sk-ant-real"},
		{provider.NewConnection("oai", provider.OpenAI, up.srv.URL, "sk-real", "env"), openai.ForwardHeaders(in), "Authorization", "Bearer sk-real"},
		{provider.NewConnection("local", provider.Local, up.srv.URL, "", "env"), openai.ForwardHeaders(in), "Authorization", ""},
	} {
		for _, h := range []string{"Authorization", "X-Api-Key", "Cookie", "X-KyGate-User", "Host"} {
			if tc.fwd.Get(h) != "" {
				t.Fatalf("%s: %s forwarded", tc.conn.Name, h)
			}
		}
		resp, _, _, err := provider.NewClient(registry(tc.conn)).Do(context.Background(), []*provider.Connection{tc.conn},
			provider.Call{Method: http.MethodPost, Path: "/v1/x", Body: []byte(`{}`), Header: tc.fwd})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		up.mu.Lock()
		got := up.headers[len(up.headers)-1]
		up.mu.Unlock()
		if got.Get(tc.header) != tc.want || strings.Contains(strings.Join(append(got.Values("Authorization"), got.Values("X-Api-Key")...), " "), "kg-virtual") {
			t.Fatalf("%s: %v", tc.conn.Name, got)
		}
		if got.Get("Content-Type") != "application/json" || got.Get("Accept") != "text/event-stream" {
			t.Fatalf("%s: %v", tc.conn.Name, got)
		}
		if tc.conn.Provider == provider.Anthropic && (got.Get("Anthropic-Version") != "2023-06-01" || got.Get("Anthropic-Beta") != "tools-2024" || got.Get("Authorization") != "") {
			t.Fatalf("%v", got)
		}
		if tc.conn.Provider == provider.OpenAI && (got.Get("OpenAI-Beta") != "assistants=v2" || got.Get("X-Api-Key") != "") {
			t.Fatalf("%v", got)
		}
	}
	if anthropic.ForwardHeaders(http.Header{}).Get("Anthropic-Version") != anthropic.DefaultVersion {
		t.Fatal("a client that names no version gets the default")
	}
}

// The console sees the last four characters of a key, never more.
func TestSnapshotShowsAHintOnly(t *testing.T) {
	s := provider.NewConnection("a", provider.OpenAI, "", "sk-proj-0123456789abcdef", "stored").Snapshot()
	if s.KeyHint != "…cdef" || s.BaseURL != provider.DefaultOpenAIBase || s.Hosting != "external" {
		t.Fatalf("%+v", s)
	}
	if provider.NewConnection("b", provider.Anthropic, "", "short", "env").Snapshot().KeyHint != "" {
		t.Fatal("a short key shows no hint")
	}
	if c := provider.NewConnection("l", provider.Local, "http://h:11434/v1/", "", "env"); c.BaseURL != "http://h:11434" || c.Hosting() != "local" {
		t.Fatalf("%q %s", c.BaseURL, c.Hosting())
	}
}
