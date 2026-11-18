package codec

import (
	"crypto/rand"
	"fmt"
)

// SAPDUIDTypeMask selects the CTCS-ID type from the top three bits of the
// SAPDU first byte. The 4-byte ALE CTCS-ID field carries the full configured
// byte, so a type above 7 keeps its full value there while the SAPDU first
// byte and the AU2 MAC input use only these low three bits, exactly as the
// reference stack's `type << 5` into a uint8 does.
const SAPDUIDTypeMask = 0x07

// HeaderFields are the configurable ALE common-header values. AU1 also uses
// ServiceClass; the other packet types ignore it. None of them is checked on
// receive: a peer's values are accepted as they arrive.
type HeaderFields struct {
	Version      uint8
	AppType      uint8
	NR           uint8
	ServiceClass uint8
}

// InvalidIDType is defined as invalid by the reference stack
// (INVALID_CTCS_ID_TYPE).
const InvalidIDType = 3

// BuildAU1 constructs the client's first handshake packet: 32 bytes, length
// field 30, ALE type AU1, SN 0, direction flag 0, 13-byte SAPDU carrying the
// local CTCS-ID, the SaF value and the 8-byte random RB.
//
// The type is carried in two places, matching the reference stack and real
// peers: the full byte in the high byte of each 4-byte ALE CTCS-ID field
// (type << 24 | id), and its low three bits in the top of the SAPDU first
// byte (type << 5 | 0x02). A configured type above 7 is therefore preserved
// in the IDs but truncated in the SAPDU, as in the reference stack.
func BuildAU1(localID, remoteID uint32, localIDType, remoteIDType uint8, saf int, rb []byte, hdr HeaderFields) (*ALEPKT, error) {
	if MacLen(saf) == 0 {
		return nil, fmt.Errorf("SaF must be 1 (3DES) or 2 (SM4)")
	}
	if len(rb) == 0 {
		rb = make([]byte, 8)
		if _, err := rand.Read(rb); err != nil {
			return nil, fmt.Errorf("random RB: %w", err)
		}
	}
	if len(rb) != 8 {
		return nil, fmt.Errorf("RB must be 8 bytes, got %d", len(rb))
	}
	sapdu := make([]byte, 0, 13)
	sapdu = append(sapdu, localIDType<<5|byte(SAPDUTypeAU1<<1))
	sapdu = append(sapdu, byte(localID>>16), byte(localID>>8), byte(localID))
	sapdu = append(sapdu, byte(saf))
	sapdu = append(sapdu, rb...)

	p := &ALEPKT{
		Version:      hdr.Version,
		AppType:      hdr.AppType,
		SN:           0,
		NR:           hdr.NR,
		Type:         ALETypeAU1,
		CallerID:     uint32(localIDType)<<24 | localID&0xFFFFFF,
		CalleeID:     uint32(remoteIDType)<<24 | remoteID&0xFFFFFF,
		ServiceClass: hdr.ServiceClass,
		HasIDs:       true,
		SAPDU:        sapdu,
	}
	p.Raw = p.Marshal()
	if len(p.Raw) != AU1TotalLen {
		return nil, fmt.Errorf("built AU1 is %d bytes, want %d", len(p.Raw), AU1TotalLen)
	}
	return p, nil
}

// BuildDI constructs a DI packet the way the reference stack sends it:
// ALE type DI, the SAPDU carrying ETY|MTI|DF, reason and sub reason.
// The reference client sends direction flag 0 (0x10).
func BuildDI(sn uint16, reason, subReason uint8, discmd *uint8, hdr HeaderFields) *ALEPKT {
	first := byte(SAPDUTypeDI << 1)
	sapdu := []byte{first, reason, subReason}
	if discmd != nil {
		sapdu = append(sapdu, *discmd)
	}
	p := &ALEPKT{
		Version: hdr.Version,
		AppType: hdr.AppType,
		SN:      sn,
		NR:      hdr.NR,
		Type:    ALETypeDI,
		HasIDs:  false,
		SAPDU:   sapdu,
	}
	p.Raw = p.Marshal()
	return p
}
