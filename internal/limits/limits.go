// Package limits protects the gateway from overload (pipeline stage 3).
//
// It caps concurrent requests and request size. Rate limits and budgets per
// organization, team, user, and key, with reserve and settle, are in rate.go
// and budget.go (capability OP-5).
package limits

// Concurrency is a cap on requests in flight.
type Concurrency struct {
	slots chan struct{}
}

// NewConcurrency allows n requests at once.
func NewConcurrency(n int) *Concurrency {
	return &Concurrency{slots: make(chan struct{}, n)}
}

// TryAcquire takes a slot, or reports false when every slot is busy.
func (c *Concurrency) TryAcquire() bool {
	select {
	case c.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release returns a slot.
func (c *Concurrency) Release() { <-c.slots }

// InFlight is the number of requests holding a slot.
func (c *Concurrency) InFlight() int { return len(c.slots) }

// DefaultMaxBodyBytes is the largest request body accepted unless
// 'serve --max-body-mb' says otherwise. It matches the Anthropic API's own
// limit on a request, so a request that a provider takes is never refused here.
const DefaultMaxBodyBytes = 32 << 20

// DefaultBodyBudget is the most request-body bytes a gateway holds at once
// unless 'serve --max-body-inflight-mb' says otherwise: 32 requests of the
// largest size. Small requests never reach it.
const DefaultBodyBudget = 1 << 30
