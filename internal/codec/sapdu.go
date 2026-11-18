package codec

import (
	"fmt"
)

// SAPDU is one parsed security-application PDU.
type SAPDU struct {
	Type      uint8 // 1 AU1, 2 AU2, 3 AU3, 5 DT, 8 DI, 9 AR
	IDType    uint8 // top three bits of the first byte: CTCS-ID type
	Direction uint8 // low bit of the first byte: 0 or 1
	SAF       int   // SaF value when the layout carries it
	SA        uint32
	Random    []byte // AU1: RB (client nonce); AU2: RA (server nonce)
	MAC       []byte
	Payload   []byte
	Reason    uint8
	SubReason uint8
	Extra     []byte

	Raw []byte
}

// Name returns the SAPDU type name.
func (s *SAPDU) Name() string { return SAPDUTypeName(s.Type) }

// SAPDUTypeName maps a SAPDU type to its name.
func SAPDUTypeName(t uint8) string {
	switch t {
	case SAPDUTypeAU1:
		return "AU1"
	case SAPDUTypeAU2:
		return "AU2"
	case SAPDUTypeAU3:
		return "AU3"
	case SAPDUTypeDT:
		return "DT"
	case SAPDUTypeDI:
		return "DI"
	case SAPDUTypeAR:
		return "AR"
	}
	return fmt.Sprintf("unknown(%d)", t)
}

// ParseSAPDU parses b. macHint is the MAC length to assume for types that do
// not carry a SaF byte (AU3, AR, DT); use MacLen(saf) or 0 when unknown.
func ParseSAPDU(b []byte, macHint int) (*SAPDU, error) {
	if len(b) < 1 {
		return nil, fmt.Errorf("empty SAPDU")
	}
	s := &SAPDU{
		Type:      (b[0] >> 1) & 0x0F,
		IDType:    (b[0] >> 5) & SAPDUIDTypeMask,
		Direction: b[0] & 0x01,
		Raw:       append([]byte(nil), b...),
	}
	rest := b[1:]
	switch s.Type {
	case SAPDUTypeAU1: // ETY|MTI|DF, SA(3), SaF(1), RB(8)
		if len(rest) != 12 {
			return s, fmt.Errorf("AU1 SAPDU is %d bytes, want 13", len(b))
		}
		s.SA = uint32(rest[0])<<16 | uint32(rest[1])<<8 | uint32(rest[2])
		s.SAF = int(rest[3])
		s.Random = append([]byte(nil), rest[4:12]...)
	case SAPDUTypeAU2: // ETY|MTI|DF, SA(3), SaF(1), RA(8), MAC(8|16)
		if len(rest) < 12 {
			return s, fmt.Errorf("AU2 SAPDU is %d bytes, want at least 13", len(b))
		}
		s.SA = uint32(rest[0])<<16 | uint32(rest[1])<<8 | uint32(rest[2])
		s.SAF = int(rest[3])
		s.Random = append([]byte(nil), rest[4:12]...)
		macLen := MacLen(s.SAF)
		if macLen == 0 {
			macLen = macHint
		}
		if len(rest) < 12+macLen {
			return s, fmt.Errorf("AU2 SAPDU truncated: %d bytes, want %d", len(b), 13+macLen)
		}
		s.MAC = append([]byte(nil), rest[12:12+macLen]...)
		s.Extra = append([]byte(nil), rest[12+macLen:]...)
	case SAPDUTypeAU3, SAPDUTypeAR: // ETY|MTI|DF, MAC(8|16)
		if macHint > 0 && len(rest) < macHint {
			return s, fmt.Errorf("%s SAPDU truncated: %d bytes, want %d", s.Name(), len(b), 1+macHint)
		}
		if macHint > 0 {
			s.MAC = append([]byte(nil), rest[:macHint]...)
			s.Extra = append([]byte(nil), rest[macHint:]...)
		} else {
			s.MAC = append([]byte(nil), rest...)
		}
	case SAPDUTypeDT: // ETY|MTI|DF, payload, MAC(8|16)
		if macHint > 0 {
			if len(rest) < macHint {
				return s, fmt.Errorf("DT SAPDU shorter than its MAC")
			}
			cut := len(rest) - macHint
			s.Payload = append([]byte(nil), rest[:cut]...)
			s.MAC = append([]byte(nil), rest[cut:]...)
		} else {
			s.Payload = append([]byte(nil), rest...)
		}
	case SAPDUTypeDI: // ETY|MTI|DF, reason, sub reason [, extra]
		if len(rest) < 2 {
			return s, fmt.Errorf("DI SAPDU truncated")
		}
		s.Reason = rest[0]
		s.SubReason = rest[1]
		s.Extra = append([]byte(nil), rest[2:]...)
	default:
		s.Extra = append([]byte(nil), rest...)
	}
	return s, nil
}

// Marshal rebuilds the SAPDU from its parsed fields.
func (s *SAPDU) Marshal() []byte {
	var out []byte
	first := (s.IDType << 5) | (s.Type << 1) | (s.Direction & 1)
	out = append(out, first)
	switch s.Type {
	case SAPDUTypeAU1:
		out = append(out, byte(s.SA>>16), byte(s.SA>>8), byte(s.SA), byte(s.SAF))
		out = append(out, s.Random...)
	case SAPDUTypeAU2:
		out = append(out, byte(s.SA>>16), byte(s.SA>>8), byte(s.SA), byte(s.SAF))
		out = append(out, s.Random...)
		out = append(out, s.MAC...)
		out = append(out, s.Extra...)
	case SAPDUTypeAU3, SAPDUTypeAR:
		out = append(out, s.MAC...)
		out = append(out, s.Extra...)
	case SAPDUTypeDT:
		out = append(out, s.Payload...)
		out = append(out, s.MAC...)
	case SAPDUTypeDI:
		out = append(out, s.Reason, s.SubReason)
		out = append(out, s.Extra...)
	default:
		out = append(out, s.Extra...)
	}
	return out
}
