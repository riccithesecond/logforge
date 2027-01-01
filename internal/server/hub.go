package server

import (
	"sync"

	"github.com/riccithesecond/logforge/internal/agent"
)

// hub fans agent events out to every SSE subscriber of a session. Sends never
// block the agent: a subscriber that falls behind is dropped and the browser's
// EventSource reconnects and re-fetches the session snapshot.
type hub struct {
	mu   sync.Mutex
	subs map[string]map[chan agent.Event]struct{}
}

func newHub() *hub { return &hub{subs: map[string]map[chan agent.Event]struct{}{}} }

func (h *hub) subscribe(id string) chan agent.Event {
	ch := make(chan agent.Event, 512)
	h.mu.Lock()
	if h.subs[id] == nil {
		h.subs[id] = map[chan agent.Event]struct{}{}
	}
	h.subs[id][ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *hub) unsubscribe(id string, ch chan agent.Event) {
	h.mu.Lock()
	if set, ok := h.subs[id]; ok {
		if _, ok := set[ch]; ok {
			delete(set, ch)
			close(ch)
		}
		if len(set) == 0 {
			delete(h.subs, id)
		}
	}
	h.mu.Unlock()
}

func (h *hub) publish(id string, ev agent.Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[id] {
		select {
		case ch <- ev:
		default:
			// Slow consumer: drop it rather than stall generation.
			delete(h.subs[id], ch)
			close(ch)
		}
	}
}
