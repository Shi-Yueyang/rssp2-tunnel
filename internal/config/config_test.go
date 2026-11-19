package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rssp2d/internal/appnet"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const minimal = `
tunnels:
  - name: ticket
    local:
      listen: 127.0.0.1:9501
    rssp2:
      peer: 127.0.0.1:4021
      local_id: "0x01010203"
      remote_id: "0x01040506"
      saf: 2
      key: "00112233445566778899aabbccddeeff"
`

const udpMinimal = `
tunnels:
  - name: udp-tun
    local:
      type: udp
      listen: 127.0.0.1:9501
      remote: 127.0.0.1:5353
    rssp2:
      peer: 127.0.0.1:4021
      local_id: "0x00010203"
      remote_id: "0x00040506"
      saf: 2
      key: "00112233445566778899aabbccddeeff"
`

func TestLoadUDP(t *testing.T) {
	cfg, err := Load(writeConfig(t, udpMinimal))
	if err != nil {
		t.Fatal(err)
	}
	tun := cfg.Tunnels[0]
	if tun.LocalType != LocalTypeUDP {
		t.Fatalf("local.type = %q, want udp", tun.LocalType)
	}
	if tun.LocalRemote == nil || tun.LocalRemote.String() != "127.0.0.1:5353" {
		t.Fatalf("local.remote = %v, want 127.0.0.1:5353", tun.LocalRemote)
	}
	if tun.ConnectMode != ConnectOnStart {
		t.Fatalf("connect_mode = %v, want on-start", tun.ConnectMode)
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimal))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tunnels) != 1 {
		t.Fatalf("tunnels = %d, want 1", len(cfg.Tunnels))
	}
	tun := cfg.Tunnels[0]
	if tun.Name != "ticket" || tun.Listen != "127.0.0.1:9501" || tun.Peer != "127.0.0.1:4021" {
		t.Fatalf("unexpected tunnel: %+v", tun)
	}
	if tun.LocalType != LocalTypeTCPServer {
		t.Fatalf("local.type = %q, want %q", tun.LocalType, LocalTypeTCPServer)
	}
	if tun.LocalID != 0x01010203 || tun.RemoteID != 0x01040506 {
		t.Fatalf("IDs = %08x/%08x", tun.LocalID, tun.RemoteID)
	}
	if tun.SAF != 2 || len(tun.Key) != 16 {
		t.Fatalf("SAF=%d key=%d", tun.SAF, len(tun.Key))
	}
	// Defaults from the working real-device AU1.
	if tun.ALEPKTVersion != 0 || tun.ApplicationType != 0x10 || tun.ServiceClass != 3 || tun.NRFlag != 1 {
		t.Fatalf("header defaults = %d/%#x/%d/%d, want 0/0x10/3/1",
			tun.ALEPKTVersion, tun.ApplicationType, tun.ServiceClass, tun.NRFlag)
	}
	if tun.ConnectFrom != nil {
		t.Fatalf("connect_from = %v, want nil", tun.ConnectFrom)
	}
	if tun.ConnectMode != ConnectOnStart {
		t.Fatalf("connect_mode = %v, want on-start", tun.ConnectMode)
	}
	if tun.Policy != appnet.Replace {
		t.Fatalf("policy = %v", tun.Policy)
	}
	if tun.QueueBytes != DefaultQueueBytes || tun.Period != DefaultPeriod || tun.MaxDTsPerTick != DefaultMaxDTsPerTick {
		t.Fatalf("defaults not applied: %+v", tun)
	}
	if tun.HandshakeTimeout != DefaultHandshakeTimeout || tun.Retry != DefaultRetry || tun.MaxRetry != DefaultMaxRetry {
		t.Fatalf("timeouts not applied: %+v", tun)
	}
}

func TestLoadOverridesAndTwoTunnels(t *testing.T) {
	body := strings.Replace(minimal, `"0x01040506"`, `"0x02040506"`, 1)
	body = strings.Replace(body, "      listen:", "      type: tcp-server\n      listen:", 1)
	body += `
      policy: reject
      queue_bytes: 8192
      period: 20ms
      max_dts_per_tick: 32
      connect_from: 127.0.0.1:5022
      alepkt_version: 7
      application_type: 0x55
      service_class: 2
      n_r_flag: 0
    connect_mode: on-tcp-connect

  - name: payment
    local:
      listen: 127.0.0.1:9502
    rssp2:
      peer: 127.0.0.1:4022
      local_id: "0x00010207"
      remote_id: "0x00040507"
      saf: 1
      key: "00112233445566778899aabbccddeeff0011223344556677"
`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tunnels) != 2 {
		t.Fatalf("tunnels = %d, want 2", len(cfg.Tunnels))
	}
	a, b := cfg.Tunnels[0], cfg.Tunnels[1]
	if a.LocalType != LocalTypeTCPServer {
		t.Fatalf("local.type = %q, want %q", a.LocalType, LocalTypeTCPServer)
	}
	if a.Policy != appnet.Reject || a.QueueBytes != 8192 || a.Period != 20*time.Millisecond || a.MaxDTsPerTick != 32 {
		t.Fatalf("overrides not applied: %+v", a)
	}
	if a.LocalID != 0x01010203 || a.RemoteID != 0x02040506 {
		t.Fatalf("IDs = %08x/%08x, want 01010203/02040506", a.LocalID, a.RemoteID)
	}
	if a.ALEPKTVersion != 7 || a.ApplicationType != 0x55 || a.ServiceClass != 2 || a.NRFlag != 0 {
		t.Fatalf("header overrides = %d/%#x/%d/%d, want 7/0x55/2/0",
			a.ALEPKTVersion, a.ApplicationType, a.ServiceClass, a.NRFlag)
	}
	if a.ConnectFrom == nil || a.ConnectFrom.String() != "127.0.0.1:5022" {
		t.Fatalf("connect_from = %v, want 127.0.0.1:5022", a.ConnectFrom)
	}
	if a.ConnectMode != ConnectOnTCPConnect {
		t.Fatalf("connect_mode = %v, want on-tcp-connect", a.ConnectMode)
	}
	if b.ConnectFrom != nil {
		t.Fatalf("second connect_from = %v, want nil", b.ConnectFrom)
	}
	if b.ConnectMode != ConnectOnStart {
		t.Fatalf("second connect_mode = %v, want on-start", b.ConnectMode)
	}
	if b.SAF != 1 || len(b.Key) != 24 || b.Policy != appnet.Replace {
		t.Fatalf("second tunnel: %+v", b)
	}
	if b.LocalID != 0x00010207 || b.RemoteID != 0x00040507 {
		t.Fatalf("second tunnel IDs = %08x/%08x", b.LocalID, b.RemoteID)
	}
	if b.ALEPKTVersion != 0 || b.ApplicationType != 0x10 || b.ServiceClass != 3 || b.NRFlag != 1 {
		t.Fatalf("second tunnel header defaults = %d/%#x/%d/%d",
			b.ALEPKTVersion, b.ApplicationType, b.ServiceClass, b.NRFlag)
	}
}

// The full 4-byte ALE CTCS-ID field accepts any type byte, because the
// 4-byte field carries all eight bits; only the SAPDU and the AU2 MAC input
// truncate the type to three bits.
func TestLoadHighIDTypes(t *testing.T) {
	cases := []struct {
		text string
		want uint32
	}{
		{"0x08010203", 0x08010203},
		{"0x10010203", 0x10010203},
		{"0xff010203", 0xff010203},
	}
	for _, tc := range cases {
		body := strings.Replace(minimal, `"0x01010203"`, `"`+tc.text+`"`, 1)
		cfg, err := Load(writeConfig(t, body))
		if err != nil {
			t.Fatalf("%s: %v", tc.text, err)
		}
		if got := cfg.Tunnels[0].LocalID; got != tc.want {
			t.Fatalf("%s parsed as %08x, want %08x", tc.text, got, tc.want)
		}
	}
}

// TestLoadSharedConnectFromDifferentPeers allows one pinned source port for
// two tunnels toward different peers: the connections have different
// 4-tuples, and the engine dials pinned sources with SO_REUSEADDR.
func TestLoadSharedConnectFromDifferentPeers(t *testing.T) {
	body := minimal + `
      connect_from: 127.0.0.1:5100
  - name: second
    local:
      listen: 127.0.0.1:9502
    rssp2:
      peer: 127.0.0.1:4022
      local_id: 0x00010204
      remote_id: 0x00040506
      saf: 2
      key: 00112233445566778899aabbccddeeff
      connect_from: 127.0.0.1:5100
`
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Tunnels) != 2 {
		t.Fatalf("tunnels = %d, want 2", len(cfg.Tunnels))
	}
	a, b := cfg.Tunnels[0], cfg.Tunnels[1]
	if a.ConnectFrom == nil || b.ConnectFrom == nil || a.ConnectFrom.String() != b.ConnectFrom.String() {
		t.Fatalf("shared connect_from not kept: %v / %v", a.ConnectFrom, b.ConnectFrom)
	}
	if a.Peer == b.Peer {
		t.Fatalf("peers should differ: %q", a.Peer)
	}
}

func TestLoadIDForms(t *testing.T) {
	for _, form := range []string{`"0x01010203"`, `"01:01:02:03"`, `"16843267"`} {
		body := strings.Replace(minimal, `"0x01010203"`, form, 1)
		cfg, err := Load(writeConfig(t, body))
		if err != nil {
			t.Fatalf("%s: %v", form, err)
		}
		if cfg.Tunnels[0].LocalID != 0x01010203 {
			t.Fatalf("%s parsed as %08x", form, cfg.Tunnels[0].LocalID)
		}
	}
	// A value without a type byte is still accepted and means type 0.
	body := strings.Replace(minimal, `"0x01010203"`, `"0x010203"`, 1)
	cfg, err := Load(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tunnels[0].LocalID != 0x00010203 {
		t.Fatalf("narrow ID parsed as %08x", cfg.Tunnels[0].LocalID)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"empty file", "", "empty"},
		{"no tunnels", "tunnels: []\n", "must not be empty"},
		{"unknown key", minimal + "    extra: 1\n", "field extra not found"},
		{"unknown key in local", strings.Replace(minimal, "      listen:", "      extra: 1\n      listen:", 1), "field extra not found"},
		{"unknown key in rssp2", minimal + "      extra: 1\n", "field extra not found"},
		{"duplicate name", minimal + `
  - name: ticket
    local:
      listen: 127.0.0.1:9502
    rssp2:
      peer: 127.0.0.1:4021
      local_id: "0x01010203"
      remote_id: "0x01040506"
      saf: 2
      key: "00112233445566778899aabbccddeeff"
`, "duplicate tunnel name"},
		{"duplicate listen", minimal + `
  - name: second
    local:
      listen: 127.0.0.1:9501
    rssp2:
      peer: 127.0.0.1:4022
      local_id: "0x00010204"
      remote_id: "0x00040506"
      saf: 2
      key: "00112233445566778899aabbccddeeff"
`, "duplicate local.listen"},
		{"missing name", strings.Replace(minimal, "name: ticket", "name: \"\"", 1), "name is required"},
		{"missing listen", strings.Replace(minimal, "      listen: 127.0.0.1:9501\n", "", 1), "local.listen is required"},
		{"bad local.type", strings.Replace(minimal, "      listen:", "      type: udp-server\n      listen:", 1), "local.type must be tcp-server or udp"},
		{"udp without remote", strings.Replace(udpMinimal, "      remote: 127.0.0.1:5353\n", "", 1), "local.remote is required"},
		{"remote on tcp tunnel", strings.Replace(minimal, "      listen:", "      remote: 127.0.0.1:5353\n      listen:", 1), "local.remote is only valid"},
		{"udp with on-tcp-connect", strings.Replace(udpMinimal, "  - name: udp-tun\n", "  - name: udp-tun\n    connect_mode: on-tcp-connect\n", 1), "connect_mode on-tcp-connect requires local.type tcp-server"},
		{"bad local.remote", strings.Replace(udpMinimal, "127.0.0.1:5353", "localhost:5353", 1), "local.remote"},
		{"local.remote port zero", strings.Replace(udpMinimal, "127.0.0.1:5353", "127.0.0.1:0", 1), "1..65535"},
		{"udp listen port zero", strings.Replace(udpMinimal, "      listen: 127.0.0.1:9501", "      listen: 127.0.0.1:0", 1), "port must not be 0"},
		{"bad saf", strings.Replace(minimal, "saf: 2", "saf: 3", 1), "saf must be"},
		{"alepkt_version too wide", minimal + "      alepkt_version: 256\n", "0..255"},
		{"application_type negative", minimal + "      application_type: -1\n", "0..255"},
		{"service_class too wide", minimal + "      service_class: 256\n", "0..255"},
		{"n_r_flag out of range", minimal + "      n_r_flag: 2\n", "0 or 1"},
		{"bad connect_mode", minimal + "    connect_mode: never\n", "on-start or on-tcp-connect"},
		{"bad key", strings.Replace(minimal, "00112233445566778899aabbccddeeff", "0011", 1), "16 bytes"},
		{"reserved id type", strings.Replace(minimal, `"0x01040506"`, `"0x03040506"`, 1), "reserved"},
		{"id over 32 bits", strings.Replace(minimal, `"0x01010203"`, `"0x101020304"`, 1), "invalid ID"},
		{"bad peer", strings.Replace(minimal, "127.0.0.1:4021", "127.0.0.1", 1), "rssp2.peer"},
		{"zero period", minimal + "      period: 0ms\n", "greater than zero"},
		{"bad policy", minimal + "      policy: maybe\n", "replace or reject"},
		{"small queue", minimal + "      queue_bytes: 10\n", "at least"},
		{"connect_from port zero", minimal + "      connect_from: 127.0.0.1:0\n", "1..65535"},
		{"connect_from wildcard", minimal + "      connect_from: 0.0.0.0:4022\n", "0.0.0.0"},
		{"connect_from hostname", minimal + "      connect_from: localhost:4022\n", "IPv4:port"},
		{"connect_from ipv6", minimal + "      connect_from: \"[::1]:4022\"\n", "IPv4"},
		{"connect_from no port", minimal + "      connect_from: 127.0.0.1\n", "IPv4:port"},
		{"connect_from ipv6 peer", strings.Replace(minimal, "127.0.0.1:4021", `"[::1]:4021"`, 1) + "      connect_from: 127.0.0.1:4022\n", "IPv6"},
		{"duplicate connect_from and peer", strings.Replace(minimal, "      saf: 2\n", "      saf: 2\n      connect_from: 127.0.0.1:5100\n", 1) + `
  - name: second
    local:
      listen: 127.0.0.1:9502
    rssp2:
      peer: 127.0.0.1:4021
      local_id: 0x00010204
      remote_id: 0x00040506
      saf: 2
      key: 00112233445566778899aabbccddeeff
      connect_from: 127.0.0.1:5100
`, "duplicate rssp2.connect_from"},
		{"two documents", minimal + "---\n" + minimal, "only one YAML document"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tc.body))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestStatusPath(t *testing.T) {
	dir := t.TempDir()
	got := StatusPath(filepath.Join(dir, "config.yaml"))
	want := filepath.Join(dir, StatusFileName)
	if got != want {
		t.Fatalf("StatusPath = %q, want %q", got, want)
	}
}
