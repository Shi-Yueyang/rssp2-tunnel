package status

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestStoreConcurrentSet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rssp2d.status.json")
	store := NewStore(path, map[string]State{
		"ticket":  {State: "starting"},
		"payment": {State: "starting"},
	})
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		name := "ticket"
		if i%2 == 1 {
			name = "payment"
		}
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			if err := store.Set(name, State{State: "connected", Reconnects: i}); err != nil {
				t.Errorf("Set: %v", err)
			}
		}(i, name)
	}
	wg.Wait()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(doc.Tunnels) != 2 {
		t.Fatalf("tunnels = %d, want 2", len(doc.Tunnels))
	}
	if doc.Tunnels["ticket"].State != "connected" || doc.Tunnels["payment"].State != "connected" {
		t.Fatalf("unexpected entries: %+v", doc.Tunnels)
	}
	if doc.Updated == "" {
		t.Fatal("updated is empty")
	}
}

func TestSnapshotIsACopy(t *testing.T) {
	store := NewStore(filepath.Join(t.TempDir(), "s.json"), map[string]State{"a": {State: "starting"}})
	snap := store.Snapshot()
	snap.Tunnels["a"] = State{State: "changed"}
	snap.Tunnels["b"] = State{State: "new"}
	if got := store.Snapshot().Tunnels; len(got) != 1 || got["a"].State != "starting" {
		t.Fatalf("snapshot mutated store: %+v", got)
	}
}
