package limits

import (
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestInFlightCapsEachKey(t *testing.T) {
	f := NewInFlight()
	r1, ok1 := f.Acquire("a", 2, false)
	r2, ok2 := f.Acquire("a", 2, false)
	if !ok1 || !ok2 || f.Of("a") != 2 {
		t.Fatalf("two fit: %v %v %d", ok1, ok2, f.Of("a"))
	}
	if _, ok := f.Acquire("a", 2, false); ok || f.Of("a") != 2 {
		t.Fatal("a third is refused and not counted")
	}
	if _, ok := f.Acquire("b", 2, false); !ok {
		t.Fatal("another key has its own count")
	}
	r1()
	r1() // a second release changes nothing
	if f.Of("a") != 1 {
		t.Fatalf("one released: %d", f.Of("a"))
	}
	r3, ok := f.Acquire("a", 2, false)
	if !ok {
		t.Fatal("a slot freed is taken again")
	}
	r2()
	r3()
	if f.Of("a") != 0 || len(f.n) != 1 {
		t.Fatalf("only keys with requests in flight stay in the map: %v", f.n)
	}
}

// With no cap every request is counted, so a cap that a policy reload adds
// applies to the requests already running; monitor mode counts and allows.
func TestInFlightCountsUncappedAndForced(t *testing.T) {
	f := NewInFlight()
	for i := 0; i < 3; i++ {
		if _, ok := f.Acquire("a", 0, false); !ok {
			t.Fatal("no cap: never refused")
		}
	}
	if _, ok := f.Acquire("a", 3, false); ok {
		t.Fatal("a cap added later counts the requests already in flight")
	}
	if _, ok := f.Acquire("a", 3, true); !ok || f.Of("a") != 4 {
		t.Fatalf("monitor mode counts and allows: %d", f.Of("a"))
	}
}

func TestInFlightConcurrent(t *testing.T) {
	f := NewInFlight()
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if release, ok := f.Acquire("k", 8, false); ok {
					if n := f.Of("k"); n > 8 {
						t.Errorf("%d in flight past a cap of 8", n)
					}
					release()
				}
			}
		}()
	}
	wg.Wait()
	if f.Of("k") != 0 {
		t.Fatalf("%d left in flight", f.Of("k"))
	}
}

func TestBytesBudget(t *testing.T) {
	b := NewBytes(100)
	if !b.TryTake(60) || b.TryTake(41) || !b.TryTake(40) || b.Used() != 100 {
		t.Fatalf("used %d", b.Used())
	}
	if !b.TryTake(0) {
		t.Fatal("nothing always fits")
	}
	b.Give(60)
	if b.Used() != 40 || !b.TryTake(60) {
		t.Fatalf("given back: %d", b.Used())
	}
}

// A declared length is taken before any byte is read; a body of unknown
// length is taken as it arrives; Release gives everything back.
func TestHeldBody(t *testing.T) {
	b := NewBytes(100)
	if _, err := Hold(io.NopCloser(strings.NewReader("")), b, 101); !errors.Is(err, ErrBodyBudget) || b.Used() != 0 {
		t.Fatalf("a declared body that does not fit is refused unread: %v, used %d", err, b.Used())
	}
	declared, err := Hold(io.NopCloser(strings.NewReader(strings.Repeat("x", 60))), b, 60)
	if err != nil || b.Used() != 60 {
		t.Fatalf("%v %d", err, b.Used())
	}
	if _, err := io.ReadAll(declared); err != nil || b.Used() != 60 {
		t.Fatalf("reading a declared body takes nothing more: %v %d", err, b.Used())
	}
	unknown, _ := Hold(io.NopCloser(strings.NewReader(strings.Repeat("y", 50))), b, -1)
	if _, err := io.ReadAll(unknown); !errors.Is(err, ErrBodyBudget) {
		t.Fatalf("past the budget while reading: %v", err)
	}
	if b.Used() > 100 {
		t.Fatalf("never past the budget: %d", b.Used())
	}
	unknown.Release()
	declared.Release()
	declared.Release()
	if b.Used() != 0 {
		t.Fatalf("all given back once: %d", b.Used())
	}
	small, _ := Hold(io.NopCloser(strings.NewReader(strings.Repeat("z", 30))), b, -1)
	if data, err := io.ReadAll(small); err != nil || len(data) != 30 || b.Used() != 30 {
		t.Fatalf("an unknown length that fits: %v %d %d", err, len(data), b.Used())
	}
	small.Release()
}
