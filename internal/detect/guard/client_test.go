package guard

// The Guard client's checks on what the Guard answers. Security fails closed
// (invariant 2): an answer that does not fit the request is an error, never a
// partial result.

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/Kytherion/KyGate/internal/detect/guard/guardpb"
)

// scripted is a Guard that answers Inspect with whatever the test sets.
type scripted struct {
	guardpb.UnimplementedGuardServer
	mu     sync.Mutex
	answer *guardpb.InspectResponse
	err    error
	last   *guardpb.InspectRequest
	ready  bool
}

func (s *scripted) Inspect(_ context.Context, r *guardpb.InspectRequest) (*guardpb.InspectResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = r
	return s.answer, s.err
}

func (s *scripted) Info(context.Context, *guardpb.InfoRequest) (*guardpb.InfoResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	return &guardpb.InfoResponse{Version: "test", Ready: s.ready, EntityTypes: []string{"PERSON"},
		Coverage: []*guardpb.Coverage{{EntityType: "PERSON", Level: "list", Detectors: []string{"recognizers"}}}}, nil
}

func (s *scripted) set(answer *guardpb.InspectResponse, err error) {
	s.mu.Lock()
	s.answer, s.err = answer, err
	s.mu.Unlock()
}

func scriptedGuard(t *testing.T) (*scripted, *Client) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := &scripted{answer: &guardpb.InspectResponse{}}
	srv := grpc.NewServer()
	guardpb.RegisterGuardServer(srv, g)
	go srv.Serve(ln)
	t.Cleanup(srv.Stop)
	t.Setenv("KYGATE_GUARD_TLS_CA", "")
	c, err := Dial(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return g, c
}

// "Zoë Ana" in bytes: Z o ë(2 bytes) space A n a: "Zoë" is 0-4, "Ana" 5-8.
var segs = []Segment{
	{Index: 0, Role: guardpb.Role_ROLE_SYSTEM, Text: "You help."},
	{Index: 3, Role: guardpb.Role_ROLE_USER, Untrusted: true, Text: "Zoë Ana"},
}

func TestInspectChecksTheAnswer(t *testing.T) {
	g, c := scriptedGuard(t)
	ctx := context.Background()
	injection := []string{"PROMPT_INJECTION"}
	score := &guardpb.Threat{SegmentId: "3", Type: "PROMPT_INJECTION", Score: 0.1}

	// A good answer: byte offsets on character boundaries, findings sorted,
	// segments sent by index.
	g.set(&guardpb.InspectResponse{Findings: []*guardpb.Finding{
		{SegmentId: "3", EntityType: "PERSON", Start: 5, End: 8, Score: 0.8},
		{SegmentId: "3", EntityType: "PERSON", Start: 0, End: 4, Score: 0.9},
	}, Threats: []*guardpb.Threat{score}}, nil)
	fs, ths, err := c.Inspect(ctx, segs, []string{"PERSON"}, injection, "v1")
	if err != nil || len(fs) != 2 || fs[0].Start != 0 || fs[0].End != 4 || fs[0].Segment != 3 || len(ths) != 1 || ths[0].Segment != 3 {
		t.Fatalf("%v %+v %+v", err, fs, ths)
	}
	if ids := []string{g.last.Segments[0].Id, g.last.Segments[1].Id}; ids[0] != "0" || ids[1] != "3" || g.last.PolicyVersion != "v1" {
		t.Fatalf("%v %+v", ids, g.last)
	}

	for name, bad := range map[string]*guardpb.InspectResponse{
		"past the end":           {Findings: []*guardpb.Finding{{SegmentId: "3", EntityType: "PERSON", Start: 5, End: 9}}, Threats: []*guardpb.Threat{score}},
		"empty":                  {Findings: []*guardpb.Finding{{SegmentId: "3", EntityType: "PERSON", Start: 4, End: 4}}, Threats: []*guardpb.Threat{score}},
		"inside a character":     {Findings: []*guardpb.Finding{{SegmentId: "3", EntityType: "PERSON", Start: 3, End: 5}}, Threats: []*guardpb.Threat{score}},
		"ends inside one":        {Findings: []*guardpb.Finding{{SegmentId: "3", EntityType: "PERSON", Start: 0, End: 3}}, Threats: []*guardpb.Threat{score}},
		"an unknown segment":     {Findings: []*guardpb.Finding{{SegmentId: "7", EntityType: "PERSON", Start: 0, End: 1}}, Threats: []*guardpb.Threat{score}},
		"a segment name":         {Findings: []*guardpb.Finding{{SegmentId: "messages.1.content", EntityType: "PERSON", Start: 0, End: 1}}, Threats: []*guardpb.Threat{score}},
		"no data type":           {Findings: []*guardpb.Finding{{SegmentId: "3", Start: 0, End: 4}}, Threats: []*guardpb.Threat{score}},
		"a threat elsewhere":     {Threats: []*guardpb.Threat{score, {SegmentId: "9", Type: "PROMPT_INJECTION"}}},
		"no score for a segment": {},
	} {
		before := c.State().Failures
		g.set(bad, nil)
		if fs, ths, err := c.Inspect(ctx, segs, []string{"PERSON"}, injection, "v1"); err == nil || fs != nil || ths != nil {
			t.Fatalf("%s: accepted: %+v %+v", name, fs, ths)
		}
		if c.State().Failures != before+1 {
			t.Fatalf("%s: not counted as a failure", name)
		}
	}
	// A trusted segment needs no threat score.
	g.set(&guardpb.InspectResponse{Threats: []*guardpb.Threat{score}}, nil)
	if _, _, err := c.Inspect(ctx, segs, nil, injection, "v1"); err != nil {
		t.Fatal(err)
	}

	// Two segments with one index are refused before any call.
	if _, _, err := c.Inspect(ctx, []Segment{segs[1], segs[1]}, nil, nil, "v1"); err == nil || !strings.Contains(err.Error(), "share the index") {
		t.Fatal(err)
	}
	if fs, ths, err := c.Inspect(ctx, nil, nil, nil, "v1"); fs != nil || ths != nil || err != nil {
		t.Fatal("nothing to inspect, nothing asked")
	}

	// The Guard's own failure is reported by its code, never its message,
	// which could quote the text it was reading.
	g.set(nil, status.Error(codes.Internal, "KeyError: 'Ana Zoë' at line 3"))
	if _, _, err := c.Inspect(ctx, segs, nil, nil, "v1"); err == nil || strings.Contains(err.Error(), "Ana") || !strings.Contains(err.Error(), "its own log says why") {
		t.Fatal(err)
	}
	if st := c.State(); strings.Contains(st.LastError, "Ana") {
		t.Fatalf("%+v", st)
	}
}

// The deadline grows with the text, up to a cap.
func TestDeadline(t *testing.T) {
	c := &Client{}
	if c.deadline(0) != DefaultTimeout || c.deadline(1000) != DefaultTimeout+PerThousandChars || c.deadline(10<<20) != MaxTimeout {
		t.Fatal(c.deadline(0), c.deadline(1000), c.deadline(10<<20))
	}
	c.Timeout = 5 * time.Second
	if c.deadline(500) != 5*time.Second+PerThousandChars/2 {
		t.Fatal(c.deadline(500))
	}
}

// What the console sees: unknown, then loading or ready from Info, then
// unreachable after a failure newer than the last Info.
func TestState(t *testing.T) {
	g, c := scriptedGuard(t)
	if st := c.State(); st.State != "unknown" || c.Ready() {
		t.Fatalf("%+v", st)
	}
	if _, ok := c.Levels(); ok {
		t.Fatal("no levels before Info")
	}
	c.Info(context.Background())
	if st := c.State(); st.State != "loading" || st.Version != "test" || len(st.Coverage) != 1 {
		t.Fatalf("%+v", st)
	}
	g.mu.Lock()
	g.ready = true
	g.mu.Unlock()
	c.Info(context.Background())
	if lv, ok := c.Levels(); !c.Ready() || !ok || lv["PERSON"] != "list" {
		t.Fatalf("%v %v", lv, ok)
	}
	time.Sleep(2 * time.Millisecond)
	g.set(nil, status.Error(codes.Unavailable, "down"))
	c.Info(context.Background())
	if st := c.State(); st.State != "unreachable" || st.Failures != 1 || !strings.Contains(st.LastError, "down") {
		t.Fatalf("%+v", st)
	}
}
