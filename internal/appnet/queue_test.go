package appnet

import "testing"

// TestQueuePushDropOldest pins the UDP feed path: a full queue makes room
// by evicting whole chunks from the head and reports the exact byte count.
func TestQueuePushDropOldest(t *testing.T) {
	q := NewQueue(30, 10) // three ten-byte chunk slots
	for i, b := range [][]byte{[]byte("aaaaaaaaaa"), []byte("bbbbbbbbbb"), []byte("cccccccccc")} {
		if d := q.PushDropOldest(b); d != 0 {
			t.Fatalf("push %d dropped %d bytes with room left", i, d)
		}
	}
	if d := q.PushDropOldest([]byte("dddddddddd")); d != 10 {
		t.Fatalf("full push dropped %d, want 10 (the oldest chunk)", d)
	}
	if got := q.Depth(); got != 30 {
		t.Fatalf("depth = %d, want 30", got)
	}
	// b, c, d survived in order; a was the eviction.
	for _, want := range []string{"bbbbbbbbbb", "cccccccccc", "dddddddddd"} {
		got, ok := q.TryPop()
		if !ok || string(got) != want {
			t.Fatalf("pop = %q/%v, want %q", got, ok, want)
		}
	}
	if _, ok := q.TryPop(); ok {
		t.Fatal("queue should be empty")
	}
}
