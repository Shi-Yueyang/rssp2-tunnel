// Package status owns the JSON document written next to the config file.
// One document holds one entry per tunnel, keyed by tunnel name.
package status

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Document is the whole status file.
type Document struct {
	Version int              `json:"version"`
	Updated string           `json:"updated"`
	Tunnels map[string]State `json:"tunnels"`
}

// State is one tunnel's entry.
type State struct {
	State        string `json:"state"` // starting | waiting | connecting | connected | retrying | stopped
	LocalType    string `json:"local_type,omitempty"`
	Listen       string `json:"listen"`
	Remote       string `json:"remote,omitempty"` // local.remote of a udp tunnel
	Peer         string `json:"peer"`
	LocalID      string `json:"local_id"`               // 8 hex digits: type<<24 | id
	RemoteID     string `json:"remote_id"`              // 8 hex digits: type<<24 | id
	ConnectFrom  string `json:"connect_from,omitempty"` // configured outbound source
	LocalAddr    string `json:"local_addr,omitempty"`   // actual source of the established connection
	SAF          int    `json:"saf"`
	HandshakeMS  int64  `json:"handshake_ms,omitempty"`
	Reconnects   int    `json:"reconnects"`
	QueueBytes   int64  `json:"queue_bytes,omitempty"`
	DroppedBytes int64  `json:"dropped_bytes,omitempty"` // udp: ignored, evicted or undeliverable bytes
	LastError    string `json:"last_error,omitempty"`
}

// Store serialises updates from every tunnel into one atomic file rewrite.
type Store struct {
	path string
	mu   sync.Mutex
	doc  Document
}

// NewStore creates a store seeded with initial entries.
func NewStore(path string, initial map[string]State) *Store {
	doc := Document{Version: 1, Tunnels: make(map[string]State, len(initial))}
	for name, st := range initial {
		doc.Tunnels[name] = st
	}
	return &Store{path: path, doc: doc}
}

// Set replaces one tunnel's entry and rewrites the document.
func (s *Store) Set(name string, st State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.doc.Tunnels[name] = st
	s.doc.Updated = time.Now().Format(time.RFC3339)
	return s.writeLocked()
}

// Flush rewrites the document without changing an entry.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.doc.Updated == "" {
		s.doc.Updated = time.Now().Format(time.RFC3339)
	}
	return s.writeLocked()
}

// Snapshot returns a copy of the current document.
func (s *Store) Snapshot() Document {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := Document{Version: s.doc.Version, Updated: s.doc.Updated, Tunnels: make(map[string]State, len(s.doc.Tunnels))}
	for name, st := range s.doc.Tunnels {
		out.Tunnels[name] = st
	}
	return out
}

func (s *Store) writeLocked() error {
	data, err := json.MarshalIndent(s.doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".rssp2d-status-*")
	if err != nil {
		return fmt.Errorf("status file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}
