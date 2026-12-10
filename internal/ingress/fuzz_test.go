package ingress

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// FuzzParse feeds request bodies to the parser of each endpoint. A body is
// refused as the caller's mistake (ErrBadRequest) or parsed; a parsed one
// gives the same segments in the same order every time (placeholder numbers
// depend on it), each segment's setter writes back to the place it was read
// from, and setting every segment to its own text changes nothing.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{"model":"gpt-4o-mini","messages":[{"role":"system","content":"You help."},{"role":"user","content":"Hi, I am Ana","name":"ana"}],"stop":["\n"],"user":"u1"}`,
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":[{"type":"text","text":"a"},{"type":"image_url","image_url":{"url":"https://x"}}]},{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{\"to\":\"a@b.example\"}"}}]},{"role":"tool","tool_call_id":"c","content":"ok"}],"tools":[{"type":"function","function":{"name":"f","description":"sends","parameters":{"type":"object","properties":{"to":{"type":"string","description":"who"}}}}}]}`,
		`{"model":"text-embedding-3-small","input":["one","two"]}`,
		`{"model":"claude-opus-5-5","max_tokens":10,"system":[{"type":"text","text":"Be brief.","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":[{"type":"text","text":"x"},{"type":"tool_result","tool_use_id":"t","content":[{"type":"text","text":"y"}]}]},{"role":"assistant","content":[{"type":"thinking","thinking":"z","signature":"s"},{"type":"tool_use","id":"t","name":"f","input":{"a.b":{"c~d":"e"}}}]}],"metadata":{"user_id":"u"}}`,
		`{"model":"m","messages":[],"unknown":{"deep":["text",1,true,null]}}`,
	} {
		for fam := uint8(0); fam < 4; fam++ {
			f.Add([]byte(s), fam)
		}
	}
	f.Fuzz(func(t *testing.T, body []byte, which uint8) {
		family, endpoint := OpenAI, Chat
		switch which % 4 {
		case 1:
			endpoint = Embeddings
		case 2:
			family, endpoint = Anthropic, Messages
		case 3:
			family, endpoint = Anthropic, CountTokens
		}
		parse := func() (*Request, map[string]any) {
			b, err := Decode(bytes.NewReader(body))
			if err != nil {
				return nil, nil
			}
			r, err := Parse(family, endpoint, b)
			if err != nil {
				if !errors.Is(err, ErrBadRequest) {
					t.Fatalf("a parse error that is not the caller's: %v", err)
				}
				return nil, nil
			}
			return r, b
		}
		r, _ := parse()
		if r == nil {
			return
		}
		again, _ := parse()
		if len(again.Segments) != len(r.Segments) {
			t.Fatalf("%d segments, then %d", len(r.Segments), len(again.Segments))
		}
		for i := range r.Segments {
			if r.Segments[i].ID != again.Segments[i].ID || r.Segments[i].Text != again.Segments[i].Text {
				t.Fatalf("segment %d: %q %q, then %q %q", i, r.Segments[i].ID, r.Segments[i].Text, again.Segments[i].ID, again.Segments[i].Text)
			}
		}

		// Setting every segment to its own text changes nothing.
		original, _ := Decode(bytes.NewReader(body))
		for _, s := range again.Segments {
			s.Set(s.Text)
		}
		if !reflect.DeepEqual(again.Body, original) {
			t.Fatalf("setting segments to their own text changed the body:\n%s\n%s", Marshal(again.Body), Marshal(original))
		}

		// Each setter writes where its segment was read: a marker per
		// segment comes back at the same index after encoding and parsing.
		for i, s := range r.Segments {
			s.Set(fmt.Sprintf("\x00marker %d\x00", i))
		}
		b2, err := Decode(bytes.NewReader(r.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		r2, err := Parse(family, endpoint, b2)
		if err != nil {
			t.Fatalf("a body with its text replaced no longer parses: %v", err)
		}
		if len(r2.Segments) != len(r.Segments) {
			t.Fatalf("%d segments, %d after replacing their text", len(r.Segments), len(r2.Segments))
		}
		for i, s := range r2.Segments {
			if want := fmt.Sprintf("\x00marker %d\x00", i); s.Text != want {
				t.Fatalf("segment %d (%s) reads %q, want %q", i, s.ID, s.Text, want)
			}
		}
	})
}
