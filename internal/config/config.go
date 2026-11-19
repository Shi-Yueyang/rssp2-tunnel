// Package config loads the YAML tunnel configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"rssp2d/internal/appnet"
	"rssp2d/internal/codec"
	"rssp2d/internal/engine"
	"rssp2d/internal/mac"
)

// Built-in defaults for the optional tunnel fields.
const (
	StatusFileName = "rssp2d.status.json"

	DefaultQueueBytes       = 4 << 20
	DefaultPeriod           = 10 * time.Millisecond
	DefaultMaxDTsPerTick    = 128
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultRetry            = time.Second
	DefaultMaxRetry         = 30 * time.Second

	// ALE common-header defaults, taken from a working real-device AU1. They
	// are used for every packet the tunnel sends; incoming packets are never
	// rejected on these values.
	DefaultALEPKTVersion   uint8 = 0
	DefaultApplicationType uint8 = 0x10
	DefaultServiceClass    uint8 = 3
	DefaultNRFlag          uint8 = 1
)

// ConnectMode selects what drives the secure connection's lifecycle.
type ConnectMode int

const (
	// ConnectOnStart connects at startup and keeps the secure connection up
	// across local app connects and disconnects. It is released with DI 0,0
	// only when the daemon stops. This is the default.
	ConnectOnStart ConnectMode = iota
	// ConnectOnTCPConnect ties the secure connection to the local app: the
	// handshake runs when an app connects, and DI 0,0 is sent when that app
	// terminates. The tunnel then waits for the next app.
	ConnectOnTCPConnect
)

// ParseConnectMode parses the optional connect_mode value.
func ParseConnectMode(s string) (ConnectMode, error) {
	switch strings.TrimSpace(s) {
	case "", "on-start":
		return ConnectOnStart, nil
	case "on-tcp-connect":
		return ConnectOnTCPConnect, nil
	}
	return 0, fmt.Errorf("connect_mode must be on-start or on-tcp-connect, got %q", s)
}

// Config is one loaded configuration file.
type Config struct {
	Tunnels []Tunnel
}

// Tunnel is one fully resolved tunnel definition.
type Tunnel struct {
	Name   string
	Listen string
	Peer   string
	// LocalID and RemoteID are full 4-byte ALE CTCS-ID field values: the
	// high byte is the CTCS-ID type (0..255, with 3 reserved as invalid) and
	// the low 24 bits are the ID. Both are required; 0 is the reference
	// default for the type. The SAPDU and the AU2 MAC input carry only the
	// low three bits of the type, so a type above 7 is truncated there.
	LocalID  uint32
	RemoteID uint32
	SAF      int
	Key      []byte

	// ALE common-header values emitted on every packet. Optional; the
	// defaults match a working real-device AU1. They are never used to
	// validate received packets.
	ALEPKTVersion   uint8
	ApplicationType uint8
	ServiceClass    uint8 // AU1 only
	NRFlag          uint8

	// ConnectMode decides when the secure connection is established and
	// released. The default keeps it up for the daemon's whole lifetime.
	ConnectMode ConnectMode

	// ConnectFrom optionally pins the outbound source tuple. Nil means the OS
	// chooses the source address and an ephemeral port.
	ConnectFrom *net.TCPAddr

	Policy           appnet.Policy
	QueueBytes       int
	Period           time.Duration
	MaxDTsPerTick    int
	HandshakeTimeout time.Duration
	Retry            time.Duration
	MaxRetry         time.Duration
}

type rawConfig struct {
	Tunnels []rawTunnel `yaml:"tunnels"`
}

type rawTunnel struct {
	Name            string         `yaml:"name"`
	Listen          string         `yaml:"listen"`
	Peer            string         `yaml:"peer"`
	LocalID         string         `yaml:"local_id"`
	RemoteID        string         `yaml:"remote_id"`
	ALEPKTVersion   *int           `yaml:"alepkt_version"`
	ApplicationType *int           `yaml:"application_type"`
	ServiceClass    *int           `yaml:"service_class"`
	NRFlag          *int           `yaml:"n_r_flag"`
	ConnectMode     string         `yaml:"connect_mode"`
	ConnectFrom     string         `yaml:"connect_from"`
	SAF             int            `yaml:"saf"`
	Key             string         `yaml:"key"`
	Policy          string         `yaml:"policy"`
	Queue           *int           `yaml:"queue_bytes"`
	Period          *durationValue `yaml:"period"`
	MaxDTs          *int           `yaml:"max_dts_per_tick"`
}

// durationValue decodes a YAML duration string such as "10ms".
type durationValue time.Duration

func (d *durationValue) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return fmt.Errorf("must be a duration string such as 10ms")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = durationValue(v)
	return nil
}

// Load reads and validates path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var raw rawConfig
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config is empty")
		}
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return nil, fmt.Errorf("only one YAML document is supported")
	} else if !errors.Is(err, io.EOF) {
		return nil, err
	}

	if len(raw.Tunnels) == 0 {
		return nil, fmt.Errorf("tunnels must not be empty")
	}

	cfg := &Config{}
	names := make(map[string]bool, len(raw.Tunnels))
	listens := make(map[string]bool, len(raw.Tunnels))
	// A pinned source port may be shared by connections to different peers:
	// the 4-tuples differ, and the engine dials pinned sources with
	// SO_REUSEADDR. Two tunnels sharing both source and peer would produce
	// identical 4-tuples, which TCP cannot tell apart, so that stays an
	// error.
	sources := make(map[[2]string]bool, len(raw.Tunnels))
	for i, rt := range raw.Tunnels {
		t, err := resolveTunnel(rt)
		if err != nil {
			label := strings.TrimSpace(rt.Name)
			if label == "" {
				label = fmt.Sprintf("#%d", i+1)
			}
			return nil, fmt.Errorf("tunnel %s: %w", label, err)
		}
		if names[t.Name] {
			return nil, fmt.Errorf("duplicate tunnel name %q", t.Name)
		}
		if listens[t.Listen] {
			return nil, fmt.Errorf("duplicate listen address %q", t.Listen)
		}
		if t.ConnectFrom != nil {
			key := [2]string{t.ConnectFrom.String(), t.Peer}
			if sources[key] {
				return nil, fmt.Errorf("duplicate connect_from %q to peer %q", key[0], key[1])
			}
			sources[key] = true
		}
		names[t.Name] = true
		listens[t.Listen] = true
		cfg.Tunnels = append(cfg.Tunnels, t)
	}
	return cfg, nil
}

// StatusPath returns the status document path for a config file: next to it.
func StatusPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), StatusFileName)
}

func resolveTunnel(rt rawTunnel) (Tunnel, error) {
	t := Tunnel{
		Name:             strings.TrimSpace(rt.Name),
		Listen:           strings.TrimSpace(rt.Listen),
		Peer:             strings.TrimSpace(rt.Peer),
		SAF:              rt.SAF,
		ALEPKTVersion:    DefaultALEPKTVersion,
		ApplicationType:  DefaultApplicationType,
		ServiceClass:     DefaultServiceClass,
		NRFlag:           DefaultNRFlag,
		ConnectMode:      ConnectOnStart,
		Policy:           appnet.Replace,
		QueueBytes:       DefaultQueueBytes,
		Period:           DefaultPeriod,
		MaxDTsPerTick:    DefaultMaxDTsPerTick,
		HandshakeTimeout: DefaultHandshakeTimeout,
		Retry:            DefaultRetry,
		MaxRetry:         DefaultMaxRetry,
	}
	if t.Name == "" {
		return Tunnel{}, errors.New("name is required")
	}
	if t.Listen == "" {
		return Tunnel{}, errors.New("listen is required")
	}
	if err := checkAddr("listen", t.Listen, true, true); err != nil {
		return Tunnel{}, err
	}
	if t.Peer == "" {
		return Tunnel{}, errors.New("peer is required")
	}
	if err := checkAddr("peer", t.Peer, false, false); err != nil {
		return Tunnel{}, err
	}
	if strings.TrimSpace(rt.ConnectFrom) != "" {
		var err error
		if t.ConnectFrom, err = parseConnectFrom(rt.ConnectFrom); err != nil {
			return Tunnel{}, err
		}
		if err := checkConnectFromPeer(t.ConnectFrom, t.Peer); err != nil {
			return Tunnel{}, err
		}
	}
	if strings.TrimSpace(rt.LocalID) == "" {
		return Tunnel{}, errors.New("local_id is required")
	}
	if strings.TrimSpace(rt.RemoteID) == "" {
		return Tunnel{}, errors.New("remote_id is required")
	}
	var err error
	if t.LocalID, err = ParseID(rt.LocalID); err != nil {
		return Tunnel{}, fmt.Errorf("local_id: %w", err)
	}
	if err := checkID("local_id", t.LocalID); err != nil {
		return Tunnel{}, err
	}
	if t.RemoteID, err = ParseID(rt.RemoteID); err != nil {
		return Tunnel{}, fmt.Errorf("remote_id: %w", err)
	}
	if err := checkID("remote_id", t.RemoteID); err != nil {
		return Tunnel{}, err
	}
	if rt.ALEPKTVersion != nil {
		if t.ALEPKTVersion, err = parseByteField("alepkt_version", *rt.ALEPKTVersion); err != nil {
			return Tunnel{}, err
		}
	}
	if rt.ApplicationType != nil {
		if t.ApplicationType, err = parseByteField("application_type", *rt.ApplicationType); err != nil {
			return Tunnel{}, err
		}
	}
	if rt.ServiceClass != nil {
		if t.ServiceClass, err = parseByteField("service_class", *rt.ServiceClass); err != nil {
			return Tunnel{}, err
		}
	}
	if rt.NRFlag != nil {
		if *rt.NRFlag != 0 && *rt.NRFlag != 1 {
			return Tunnel{}, fmt.Errorf("n_r_flag must be 0 or 1, got %d", *rt.NRFlag)
		}
		t.NRFlag = uint8(*rt.NRFlag)
	}
	if t.ConnectMode, err = ParseConnectMode(rt.ConnectMode); err != nil {
		return Tunnel{}, err
	}
	if t.SAF != 1 && t.SAF != 2 {
		return Tunnel{}, fmt.Errorf("saf must be 1 (3DES) or 2 (SM4), got %d", t.SAF)
	}
	if strings.TrimSpace(rt.Key) == "" {
		return Tunnel{}, errors.New("key is required")
	}
	if t.Key, err = mac.ParseKey(rt.Key, t.SAF); err != nil {
		return Tunnel{}, err
	}
	if rt.Policy != "" {
		if t.Policy, err = appnet.ParsePolicy(rt.Policy); err != nil {
			return Tunnel{}, err
		}
	}
	if rt.Queue != nil {
		if *rt.Queue < engine.MaxDTDataLen {
			return Tunnel{}, fmt.Errorf("queue_bytes must be at least %d", engine.MaxDTDataLen)
		}
		t.QueueBytes = *rt.Queue
	}
	if rt.Period != nil {
		d := time.Duration(*rt.Period)
		if d <= 0 {
			return Tunnel{}, errors.New("period must be greater than zero")
		}
		t.Period = d
	}
	if rt.MaxDTs != nil {
		if *rt.MaxDTs <= 0 {
			return Tunnel{}, errors.New("max_dts_per_tick must be greater than zero")
		}
		t.MaxDTsPerTick = *rt.MaxDTs
	}
	return t, nil
}

// parseConnectFrom parses the optional outbound source tuple. Only a literal
// IPv4 address and a concrete port are accepted; 0.0.0.0 and port 0 would
// leave part of the tuple to the OS, which defeats the purpose.
func parseConnectFrom(s string) (*net.TCPAddr, error) {
	s = strings.TrimSpace(s)
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, fmt.Errorf("connect_from %q: must be IPv4:port", s)
	}
	if !ap.Addr().Is4() {
		return nil, fmt.Errorf("connect_from %q: only IPv4 addresses are supported", s)
	}
	if ap.Addr().IsUnspecified() {
		return nil, fmt.Errorf("connect_from %q: 0.0.0.0 is not a source address", s)
	}
	if ap.Port() == 0 {
		return nil, fmt.Errorf("connect_from %q: port must be 1..65535", s)
	}
	return &net.TCPAddr{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port())}, nil
}

// checkConnectFromPeer rejects the combination of an IPv4 source and an
// IPv6 peer literal. A hostname is left to the dialer, which reports the
// family mismatch if it resolves to IPv6.
func checkConnectFromPeer(local *net.TCPAddr, peer string) error {
	host, _, err := net.SplitHostPort(peer)
	if err != nil {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return fmt.Errorf("connect_from is IPv4-only but peer %q is IPv6", peer)
	}
	return nil
}

// parseByteField validates one configurable ALE header byte.
func parseByteField(field string, v int) (uint8, error) {
	if v < 0 || v > 0xFF {
		return 0, fmt.Errorf("%s must be 0..255, got %d", field, v)
	}
	return uint8(v), nil
}

// checkID validates the full 4-byte CTCS-ID field. The high byte is the
// CTCS-ID type: any byte value is accepted, because the 4-byte ALE field
// carries all eight bits, while the SAPDU first byte and the AU2 MAC input
// carry only its low three bits. Type 3 stays reserved as invalid by the
// reference stack (INVALID_CTCS_ID_TYPE).
func checkID(field string, v uint32) error {
	if v>>24 == codec.InvalidIDType {
		return fmt.Errorf("%s %08x: CTCS-ID type 3 is reserved as invalid", field, v)
	}
	return nil
}

func checkAddr(field, s string, allowEmptyHost, allowZeroPort bool) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("%s %q: %v", field, s, err)
	}
	if !allowEmptyHost && host == "" {
		return fmt.Errorf("%s %q: host is empty", field, s)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("%s %q: invalid port", field, s)
	}
	if !allowZeroPort && n == 0 {
		return fmt.Errorf("%s %q: port must not be 0", field, s)
	}
	return nil
}
