package pipeline

import (
	"bytes"
	"strings"
	"testing"
	"testing/iotest"
)

func sseEventsOf(t *testing.T, r interface{ Read([]byte) (int, error) }) []sseEvent {
	t.Helper()
	var out []sseEvent
	if err := readSSE(r, func(e sseEvent) error { out = append(out, e); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

// FuzzReadSSE: a provider's stream reads the same however its bytes arrive,
// and an event written by the rules of server-sent events reads back as
// written.
func FuzzReadSSE(f *testing.F) {
	f.Add([]byte("event: message_start\ndata: {\"a\":1}\n\n: keep-alive\n\ndata: [DONE]\n\n"), "content_block_delta", "line one\nline two")
	f.Add([]byte("data: a\r\ndata:b\r\n\r\nevent: x\n\n"), "", "")
	f.Add([]byte("data: no end"), "ping", " leading space")
	f.Fuzz(func(t *testing.T, raw []byte, name, data string) {
		whole, piecewise := sseEventsOf(t, bytes.NewReader(raw)), sseEventsOf(t, iotest.OneByteReader(bytes.NewReader(raw)))
		if len(whole) != len(piecewise) {
			t.Fatalf("%d events at once, %d byte by byte", len(whole), len(piecewise))
		}
		for i := range whole {
			if whole[i].Event != piecewise[i].Event || !bytes.Equal(whole[i].Data, piecewise[i].Data) {
				t.Fatalf("event %d: %+v, byte by byte %+v", i, whole[i], piecewise[i])
			}
		}

		// Write one event, then read it back. Names hold no line break and
		// no surrounding space; data lines end at a line break.
		name = strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(name))
		data = strings.ReplaceAll(data, "\r", "")
		var b strings.Builder
		if name != "" {
			b.WriteString("event: " + name + "\n")
		}
		for _, line := range strings.Split(data, "\n") {
			b.WriteString("data: " + line + "\n")
		}
		b.WriteString("\n")
		got := sseEventsOf(t, strings.NewReader(b.String()))
		if len(got) != 1 || got[0].Event != name || string(got[0].Data) != data {
			t.Fatalf("wrote %q %q, read %+v", name, data, got)
		}
	})
}
