package codec

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// ALEPKT is one parsed ALE packet.
type ALEPKT struct {
	LenField uint16 // value stored in the packet's length field
	Version  uint8
	AppType  uint8
	SN       uint16
	NR       uint8
	Type     uint8
	CRC      uint16

	// AU1 only.
	CallerID     uint32
	CalleeID     uint32
	ServiceClass uint8
	HasIDs       bool

	// AU2 only.
	LocalID    uint32
	HasLocalID bool

	SAPDU []byte
	Raw   []byte
}

// TotalLen is the packet length including the two-byte length field.
func (p *ALEPKT) TotalLen() int { return int(p.LenField) + LengthFieldBias }

// TypeName returns a human-readable ALE type.
func (p *ALEPKT) TypeName() string { return ALETypeName(p.Type) }

// ALETypeName maps an ALE type byte to its name.
func ALETypeName(t uint8) string {
	switch t {
	case ALETypeAU1:
		return "AU1"
	case ALETypeAU2:
		return "AU2"
	case ALETypeDT:
		return "DT"
	case ALETypeDI:
		return "DI"
	case ALETypeDT5:
		return "DT5"
	}
	return fmt.Sprintf("unknown(%d)", t)
}

// Errors returned by ParseALEPKT. The caller can use the specifics to decide
// whether the frame is worth skipping wholesale during a boundary search.
var (
	ErrTooShort    = errors.New("packet shorter than an ALE header")
	ErrLengthField = errors.New("length field does not match the available bytes")
	ErrType        = errors.New("unknown ALE packet type")
	ErrCRC         = errors.New("ALE header CRC mismatch")
)

// StructuralError reports an error that was found while the length field was
// still plausible: the frame can be skipped whole.
type StructuralError struct {
	Err error
}

func (e *StructuralError) Error() string { return e.Err.Error() }
func (e *StructuralError) Unwrap() error { return e.Err }

// PeekLength returns the total length announced by the first two bytes
// without validating anything else. It is used to resynchronise.
func PeekLength(b []byte) (total int, ok bool) {
	if len(b) < 2 {
		return 0, false
	}
	total = int(binary.BigEndian.Uint16(b)) + LengthFieldBias
	if total < ALEHeaderLen || total > 4096 {
		return 0, false
	}
	return total, true
}

// ParseALEPKT parses and validates one complete ALE packet. The caller must
// supply exactly the bytes of that packet (TotalLen long).
func ParseALEPKT(b []byte) (*ALEPKT, error) {
	if len(b) < ALEHeaderLen {
		return nil, ErrTooShort
	}
	p := &ALEPKT{
		LenField: binary.BigEndian.Uint16(b[0:2]),
		Version:  b[2],
		AppType:  b[3],
		SN:       binary.BigEndian.Uint16(b[4:6]),
		NR:       b[6],
		Type:     b[7],
		CRC:      binary.BigEndian.Uint16(b[8:10]),
	}
	if p.TotalLen() != len(b) {
		return p, &StructuralError{ErrLengthField}
	}
	// Version, application type, service class and N/R are protocol values the
	// peer chooses; they are recorded but never used to reject a packet.
	if p.Type < ALETypeAU1 || p.Type > ALETypeMax {
		return p, &StructuralError{ErrType}
	}
	if want := CRC16(b[0:8]); want != p.CRC {
		return p, ErrCRC
	}

	rest := b[ALEHeaderLen:]
	switch p.Type {
	case ALETypeAU1:
		if len(b) != AU1TotalLen {
			return p, &StructuralError{fmt.Errorf("AU1 is %d bytes, want %d", len(b), AU1TotalLen)}
		}
		if len(rest) < 9 {
			return p, ErrTooShort
		}
		p.CallerID = uint32(rest[0])<<24 | uint32(rest[1])<<16 | uint32(rest[2])<<8 | uint32(rest[3])
		p.CalleeID = uint32(rest[4])<<24 | uint32(rest[5])<<16 | uint32(rest[6])<<8 | uint32(rest[7])
		p.ServiceClass = rest[8]
		p.HasIDs = true
		p.SAPDU = rest[9:]
	case ALETypeAU2:
		if len(rest) < 4 {
			return p, ErrTooShort
		}
		p.LocalID = uint32(rest[0])<<24 | uint32(rest[1])<<16 | uint32(rest[2])<<8 | uint32(rest[3])
		p.HasLocalID = true
		p.SAPDU = rest[4:]
	default:
		p.SAPDU = rest
	}

	p.Raw = append([]byte(nil), b...)
	return p, nil
}

// Marshal rebuilds the packet from its fields and recomputes the CRC. For a
// packet produced by ParseALEPKT the result is byte-identical to Raw.
func (p *ALEPKT) Marshal() []byte {
	total := ALEHeaderLen + len(p.SAPDU)
	if p.HasIDs {
		total += 9
	}
	if p.HasLocalID {
		total += 4
	}
	out := make([]byte, total)
	binary.BigEndian.PutUint16(out[0:2], uint16(total-LengthFieldBias))
	out[2] = p.Version
	out[3] = p.AppType
	binary.BigEndian.PutUint16(out[4:6], p.SN)
	out[6] = p.NR
	out[7] = p.Type
	crc := CRC16(out[0:8])
	binary.BigEndian.PutUint16(out[8:10], crc)

	off := ALEHeaderLen
	if p.HasIDs {
		putUint32(out[off:], p.CallerID)
		putUint32(out[off+4:], p.CalleeID)
		out[off+8] = p.ServiceClass
		off += 9
	}
	if p.HasLocalID {
		putUint32(out[off:], p.LocalID)
		off += 4
	}
	copy(out[off:], p.SAPDU)
	return out
}

func putUint32(b []byte, v uint32) {
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}
