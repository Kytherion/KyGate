package events_test

// The event spool (GV-3, OB-1, architecture §4.8): events reach the disk
// first, then the event store, at least once; event IDs let the store drop
// duplicates.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/Kytherion/KyGate/internal/events"
	"github.com/Kytherion/KyGate/internal/store"
	"github.com/Kytherion/KyGate/internal/store/sqlite"
)

// memStore records what the spool delivers. The spool calls only
// InsertEvents; the embedded interface stands in for the rest.
type memStore struct {
	store.EventStore

	mu      sync.Mutex
	got     []store.Event
	fail    error // returned instead of storing
	failAck error // returned after storing: the batch arrived, the answer was lost
}

func (m *memStore) InsertEvents(_ context.Context, evs []store.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	m.got = append(m.got, evs...)
	return m.failAck
}

func (m *memStore) ids() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.got))
	for i, e := range m.got {
		out[i] = e.ID
	}
	return out
}

func (m *memStore) set(fail, failAck error) {
	m.mu.Lock()
	m.fail, m.failAck = fail, failAck
	m.mu.Unlock()
}

func event(id string) *store.Event {
	return &store.Event{ID: id, Time: time.Now().UTC(), OrgID: "org_test", Family: "openai", Endpoint: "chat", Status: 200, Outcome: "ok"}
}

func openSpool(t *testing.T, dir string, maxBytes int64) *events.Spool {
	t.Helper()
	s, err := events.OpenSpool(dir, maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func appendAll(t *testing.T, s *events.Spool, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := s.Append(event(id)); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
}

func equal(a, b []string) bool {
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// files lists the spool directory, so a test can see what stays on disk.
func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func TestDeliverMovesEventsToTheStore(t *testing.T) {
	dir := t.TempDir()
	s := openSpool(t, dir, 1<<20)
	appendAll(t, s, "e1", "e2", "e3")
	if s.Bytes() == 0 {
		t.Fatal("appended events count toward the spool's size")
	}
	st := &memStore{}
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := st.ids(); !equal(got, []string{"e1", "e2", "e3"}) {
		t.Fatalf("delivered %v, want e1 e2 e3 in order", got)
	}
	if s.Bytes() != 0 {
		t.Fatalf("a delivered spool is empty, holds %d bytes", s.Bytes())
	}
	if got := files(t, dir); !equal(got, []string{"current.jsonl"}) {
		t.Fatalf("delivered segments are removed; the directory holds %v", got)
	}
	h := s.Health()
	if h.LastDelivery.IsZero() || h.LastError != "" || h.Bytes != 0 {
		t.Fatalf("health after a delivery: %+v", h)
	}

	// Nothing new: a delivery sends nothing again.
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if n := len(st.ids()); n != 3 {
		t.Fatalf("an empty spool delivered again: %d events in the store", n)
	}
}

// A store that refuses keeps every event in the spool; the next delivery
// sends them, oldest first, with what arrived in between.
func TestFailedDeliveryKeepsEvents(t *testing.T) {
	dir := t.TempDir()
	s := openSpool(t, dir, 1<<20)
	st := &memStore{}
	st.set(errors.New("database is down"), nil)
	appendAll(t, s, "e1", "e2")
	if err := s.Deliver(context.Background(), st); err == nil {
		t.Fatal("a refused delivery is an error")
	}
	held := s.Bytes()
	if held == 0 {
		t.Fatal("refused events stay in the spool")
	}
	if h := s.Health(); h.LastError != "database is down" || h.LastErrorAt.IsZero() || !h.LastDelivery.IsZero() || h.Bytes != held {
		t.Fatalf("health after a refused delivery: %+v", h)
	}

	appendAll(t, s, "e3")
	if err := s.Deliver(context.Background(), st); err == nil {
		t.Fatal("still refused")
	}
	st.set(nil, nil)
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := st.ids(); !equal(got, []string{"e1", "e2", "e3"}) {
		t.Fatalf("delivered %v, want e1 e2 e3 in order", got)
	}
	if s.Bytes() != 0 || s.Health().LastDelivery.IsZero() {
		t.Fatalf("after the retry: %d bytes, health %+v", s.Bytes(), s.Health())
	}
}

// At least once: when the store took a batch but its answer was lost, the
// batch is sent again, and the store keeps one copy of each event by its ID.
func TestRedeliveryIsDroppedByTheStore(t *testing.T) {
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "kygate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lostAck := &lostAckStore{EventStore: db}
	s := openSpool(t, t.TempDir(), 1<<20)
	appendAll(t, s, "e1", "e2")
	ctx := context.Background()
	if err := s.Deliver(ctx, lostAck); err == nil {
		t.Fatal("a lost answer is an error")
	}
	if s.Bytes() == 0 {
		t.Fatal("a batch without an answer stays in the spool")
	}
	if err := s.Deliver(ctx, db); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tot, err := db.Totals(ctx, store.Range{From: now.Add(-time.Hour), To: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if tot.Requests != 2 {
		t.Fatalf("each event is stored once, delivered twice: %d requests", tot.Requests)
	}
}

// lostAckStore stores a batch in the real store, then reports a failure.
type lostAckStore struct{ store.EventStore }

func (l *lostAckStore) InsertEvents(ctx context.Context, evs []store.Event) error {
	if err := l.EventStore.InsertEvents(ctx, evs); err != nil {
		return err
	}
	return errors.New("connection reset before the answer")
}

// A gateway that stops, or crashes, before delivering loses nothing that
// reached the spool: the next start delivers it.
func TestReopenDeliversWhatAPreviousRunLeft(t *testing.T) {
	dir := t.TempDir()
	first, err := events.OpenSpool(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	appendAll(t, first, "e1", "e2")
	left := first.Bytes()
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	s := openSpool(t, dir, 1<<20)
	if s.Bytes() != left {
		t.Fatalf("the reopened spool counts %d bytes, the previous run left %d", s.Bytes(), left)
	}
	appendAll(t, s, "e3")
	st := &memStore{}
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := st.ids(); !equal(got, []string{"e1", "e2", "e3"}) {
		t.Fatalf("delivered %v, want the previous run's events first", got)
	}
}

// A crash can leave half a line at the end of the file: it is skipped, and
// every whole line is delivered.
func TestTornLastLineIsSkipped(t *testing.T) {
	dir := t.TempDir()
	text := `{"id":"e1","ts":"2026-11-29T10:00:00Z","org_id":"org_test","family":"openai","endpoint":"chat"}` + "\n" +
		`{"id":"e2","ts":"2026-11-29T10:00:01Z","org_id":"org_test","family":"openai","endpoint":"chat"}` + "\n" +
		`{"id":"e3","ts":"2026-11-29T10:00:02Z","org_id":"org_t`
	if err := os.WriteFile(filepath.Join(dir, "current.jsonl"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openSpool(t, dir, 1<<20)
	st := &memStore{}
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := st.ids(); !equal(got, []string{"e1", "e2"}) {
		t.Fatalf("delivered %v, want e1 e2", got)
	}
	if s.Bytes() != 0 {
		t.Fatalf("the torn segment is removed with the rest, %d bytes left", s.Bytes())
	}
}

// A full spool drops new events, counts them, and takes events again once a
// delivery has made room.
func TestFullSpoolDropsAndCounts(t *testing.T) {
	dir := t.TempDir()
	s := openSpool(t, dir, 1) // full after one event
	appendAll(t, s, "e1")
	if !s.Full() {
		t.Fatal("the spool is over its limit")
	}
	for _, id := range []string{"e2", "e3"} {
		if err := s.Append(event(id)); !errors.Is(err, events.ErrSpoolFull) {
			t.Fatalf("append %s to a full spool: %v", id, err)
		}
	}
	if s.Dropped() != 2 || s.Health().Dropped != 2 {
		t.Fatalf("dropped %d (health %d), want 2", s.Dropped(), s.Health().Dropped)
	}

	st := &memStore{}
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if s.Full() {
		t.Fatal("a delivery makes room")
	}
	appendAll(t, s, "e4")
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := st.ids(); !equal(got, []string{"e1", "e4"}) {
		t.Fatalf("delivered %v, want e1 e4", got)
	}
	if s.Dropped() != 2 {
		t.Fatalf("the dropped count is kept: %d", s.Dropped())
	}
}

// A segment that cannot be read is set aside as .bad, for inspection, and
// does not hold back the segments after it.
func TestUnreadableSegmentIsSetAside(t *testing.T) {
	dir := t.TempDir()
	// A directory where a segment should be: it opens, but cannot be read.
	// Its name sorts before every segment a spool writes.
	bad := "seg-00000000000000000000-000000.jsonl"
	if err := os.Mkdir(filepath.Join(dir, bad), 0o700); err != nil {
		t.Fatal(err)
	}
	s := openSpool(t, dir, 1<<20)
	appendAll(t, s, "e1")
	st := &memStore{}
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if got := st.ids(); !equal(got, []string{"e1"}) {
		t.Fatalf("delivered %v, want e1", got)
	}
	names := files(t, dir)
	sort.Strings(names)
	if !equal(names, []string{"current.jsonl", bad + ".bad"}) {
		t.Fatalf("the directory holds %v", names)
	}
}

// Events appended while deliveries run all arrive, each once.
func TestAppendWhileDelivering(t *testing.T) {
	s := openSpool(t, t.TempDir(), 64<<20)
	st := &memStore{}
	ctx, stop := context.WithCancel(context.Background())
	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		for ctx.Err() == nil {
			if err := s.Deliver(ctx, st); err != nil && ctx.Err() == nil {
				t.Error(err)
				return
			}
		}
	}()

	const writers, each = 8, 200
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				if err := s.Append(event(fmt.Sprintf("w%d-%d", w, i))); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	stop()
	<-delivered
	if err := s.Deliver(context.Background(), st); err != nil {
		t.Fatal(err)
	}

	seen := map[string]int{}
	for _, id := range st.ids() {
		seen[id]++
	}
	if len(seen) != writers*each {
		t.Fatalf("%d distinct events delivered, want %d", len(seen), writers*each)
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("%s delivered %d times by a store that never failed", id, n)
		}
	}
	if s.Bytes() != 0 {
		t.Fatalf("%d bytes left after the last delivery", s.Bytes())
	}
}

// Run delivers once more when it stops, so a clean shutdown leaves nothing
// waiting.
func TestRunDeliversOnStop(t *testing.T) {
	s := openSpool(t, t.TempDir(), 1<<20)
	st := &memStore{}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, st, time.Hour) // no tick during the test: only the last delivery
	}()
	appendAll(t, s, "e1", "e2")
	stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	if got := st.ids(); !equal(got, []string{"e1", "e2"}) {
		t.Fatalf("delivered %v on stop, want e1 e2", got)
	}
}
