package codec

import (
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

// Input is a decoded byte stream plus how it was obtained.
type Input struct {
	Stream []byte
	Kind   string // "pcap", "pcapng", "raw" or "hex"
}

// LoadInput reads path ("-" for stdin) and returns the ALE byte stream.
// format is "auto" unless the caller forces pcap, pcapng, raw or hex.
func LoadInput(path, format string) (*Input, error) {
	var data []byte
	var err error
	if path == "-" || path == "" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return ParseInput(data, format)
}

// ParseInput turns raw file content into an ALE byte stream.
func ParseInput(data []byte, format string) (*Input, error) {
	if format == "" {
		format = "auto"
	}
	if format == "auto" {
		switch {
		case looksLikePCAP(data):
			format = "pcap"
		case looksLikePCAPNG(data):
			format = "pcapng"
		case looksLikeHex(data):
			format = "hex"
		default:
			format = "raw"
		}
	}
	switch format {
	case "pcap", "pcapng":
		payloads, kind, err := PayloadsFromCapture(data)
		if err != nil {
			return nil, err
		}
		var stream []byte
		for _, p := range payloads {
			stream = append(stream, p...)
		}
		return &Input{Stream: stream, Kind: kind}, nil
	case "hex":
		clean := stripHexSeparators(string(data))
		if len(clean)%2 != 0 {
			return nil, fmt.Errorf("hex input has an odd number of digits")
		}
		b, err := hex.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("hex input: %w", err)
		}
		return &Input{Stream: b, Kind: "hex"}, nil
	case "raw":
		return &Input{Stream: data, Kind: "raw"}, nil
	}
	return nil, fmt.Errorf("unknown input format %q", format)
}

func looksLikePCAP(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	switch {
	case data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1:
		return true
	case data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4:
		return true
	case data[0] == 0x4d && data[1] == 0x3c && data[2] == 0xb2 && data[3] == 0xa1:
		return true
	case data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0x3c && data[3] == 0x4d:
		return true
	}
	return false
}

func looksLikePCAPNG(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x0a && data[1] == 0x0d &&
		data[2] == 0x0d && data[3] == 0x0a
}

func looksLikeHex(data []byte) bool {
	s := string(data)
	if len(s) == 0 {
		return false
	}
	digits := 0
	for _, r := range s {
		switch {
		case r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ':' || r == '-' || r == ',':
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			digits++
		default:
			return false
		}
	}
	return digits > 0 && digits%2 == 0
}

func stripHexSeparators(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n', ':', '-', ',':
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
