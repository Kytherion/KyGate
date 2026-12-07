package policy

import (
	"strings"
	"testing"
)

func TestConcurrentRequests(t *testing.T) {
	p, err := Parse([]byte(minimal+"rate_limits:\n  per_key: { requests_per_minute: 60, concurrent_requests: 8 }\n  keys:\n    batch: { concurrent_requests: 64 }\n"), "policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if p.RateLimits.ForKey("any").ConcurrentRequests != 8 || p.RateLimits.ForKey("batch").ConcurrentRequests != 64 {
		t.Fatalf("%+v", p.RateLimits)
	}
	if p.RateLimits.ForKey("batch").RequestsPerMinute != 0 {
		t.Fatal("a named key's entry replaces per_key whole")
	}
	for _, bad := range []string{
		"rate_limits:\n  per_key: { concurrent_requests: -1 }\n",
		"rate_limits:\n  keys:\n    batch: { concurrent_requests: -1 }\n",
	} {
		if _, err := Parse([]byte(minimal+bad), "policy.yaml"); err == nil || !strings.Contains(err.Error(), "positive") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	_, err = Parse([]byte(minimal+"rate_limits:\n  per_user: { concurrent_requests: 2 }\n"), "policy.yaml")
	if err == nil || !strings.Contains(err.Error(), "per key") {
		t.Fatalf("a person's requests in flight are not capped: refused, never ignored: %v", err)
	}
}

// The most specific level's rate limits win, the cap included.
func TestConcurrentRequestsPerLevel(t *testing.T) {
	p, err := Effective([]byte(orgPolicy+"rate_limits:\n  per_key: { concurrent_requests: 8 }\n"), "policy.yaml", []LevelFile{
		level("team", "eng", "rate_limits: { per_key: { concurrent_requests: 2 } }\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := p.RateLimits.ForKey("any").ConcurrentRequests; n != 2 {
		t.Fatalf("the team's cap: %d", n)
	}
}
