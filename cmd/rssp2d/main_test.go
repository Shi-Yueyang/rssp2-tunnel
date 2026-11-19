package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"rssp2d/internal/status"
)

// readStatus loads the status document for a config, retrying until want
// returns true for the named tunnel or the deadline passes.
func readStatus(t *testing.T, configPath, name string, want func(status.State) bool) status.State {
	t.Helper()
	path := filepath.Join(filepath.Dir(configPath), "rssp2d.status.json")
	deadline := time.Now().Add(5 * time.Second)
	var last status.State
	for {
		data, err := os.ReadFile(path)
		if err == nil {
			var doc status.Document
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatalf("status JSON: %v", err)
			}
			last = doc.Tunnels[name]
			if want(last) {
				return last
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("status for %q never matched: %+v", name, last)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRunRejectsWrongArgCount(t *testing.T) {
	if rc := run([]string{"a", "b"}); rc != 2 {
		t.Fatalf("two args: rc=%d, want 2", rc)
	}
}

// TestFindDefaultConfig pins the no-argument search order: config.yaml in
// the directory, then in its parent, then an error.
func TestFindDefaultConfig(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "run")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := findDefaultConfig(dir); err == nil {
		t.Fatal("found a config that does not exist")
	}

	write := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("tunnels: []\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(parent, "config.yaml"))
	got, err := findDefaultConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "..", "config.yaml"); got != want {
		t.Fatalf("parent-only: got %q, want %q", got, want)
	}

	// The working directory wins over the parent.
	write(filepath.Join(dir, "config.yaml"))
	got, err = findDefaultConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "config.yaml"); got != want {
		t.Fatalf("local first: got %q, want %q", got, want)
	}
}

func TestRunRejectsMissingConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	if rc := runConfig(context.Background(), path); rc != 2 {
		t.Fatalf("missing config: rc=%d, want 2", rc)
	}
}

// TestRunDaemonOnTCPConnectTracksLocalApp proves the on-tcp-connect
// lifecycle: the tunnel waits without a peer connection until a local app
// connects, releases the attempt when that app closes, and waits again.
func TestRunDaemonOnTCPConnectTracksLocalApp(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	body := `tunnels:
  - name: test
    connect_mode: on-tcp-connect
    local:
      type: tcp-server
      listen: 127.0.0.1:0
    rssp2:
      peer: 127.0.0.1:1
      local_id: "0x01010203"
      remote_id: "0x01040506"
      saf: 2
      key: "00112233445566778899aabbccddeeff"
`
	if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- runConfig(ctx, configPath) }()
	defer func() {
		cancel()
		select {
		case rc := <-done:
			if rc != 0 {
				t.Errorf("rc=%d, want 0", rc)
			}
		case <-time.After(10 * time.Second):
			t.Error("daemon did not stop after cancel")
		}
	}()

	// No app yet: no dial, no handshake, no retries.
	st := readStatus(t, configPath, "test", func(s status.State) bool {
		return s.State == "waiting"
	})
	if st.Listen == "" {
		t.Fatalf("status has no listen address: %+v", st)
	}

	conn, err := net.Dial("tcp", st.Listen)
	if err != nil {
		t.Fatal(err)
	}
	// An app is connected, so the tunnel now attempts the (refused) peer.
	readStatus(t, configPath, "test", func(s status.State) bool {
		return s.State == "retrying"
	})

	// The app closing releases the attempt and returns the tunnel to waiting.
	conn.Close()
	readStatus(t, configPath, "test", func(s status.State) bool {
		return s.State == "waiting" && s.LastError == ""
	})
}

func TestRunDaemonStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	body := `tunnels:
  - name: test
    local:
      listen: 127.0.0.1:0
    rssp2:
      peer: 127.0.0.1:1
      local_id: "0x01010203"
      remote_id: "0x01040506"
      saf: 2
      key: "00112233445566778899aabbccddeeff"
`
	if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- runConfig(ctx, configPath) }()

	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case rc := <-done:
		if rc != 0 {
			t.Fatalf("rc=%d, want 0", rc)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not stop after cancel")
	}

	data, err := os.ReadFile(filepath.Join(dir, "rssp2d.status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc status.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("status JSON: %v", err)
	}
	st, ok := doc.Tunnels["test"]
	if !ok {
		t.Fatalf("missing status entry: %+v", doc.Tunnels)
	}
	if st.State != "stopped" {
		t.Fatalf("state=%q, want stopped", st.State)
	}
	if st.Listen == "" || st.Peer != "127.0.0.1:1" || st.SAF != 2 {
		t.Fatalf("unexpected status entry: %+v", st)
	}
}
