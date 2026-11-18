package engine

import (
	"fmt"

	"rssp2d/internal/codec"
	"rssp2d/internal/mac"
)

// MaxDTDataLen is the largest application payload one DT carries. The
// reference stack's MAX_SAFETY_USER_DATA_LEN is 1348 bytes, which keeps a DT
// (10-byte ALE header + SAPDU type + payload + MAC) inside
// MAX_SAFETY_PROTOCOL_DATA_LEN = 1394 bytes for both safety algorithms.
const MaxDTDataLen = 1348

// SAPDU first bytes for application data. The low bit is the direction:
// 0 for client → server, 1 for server → client.
const (
	sapduDTClient = byte(codec.SAPDUTypeDT)<<1 | 0 // 0x0a
	sapduDTServer = byte(codec.SAPDUTypeDT)<<1 | 1 // 0x0b
)

// ProtocolError reports a well-formed packet that breaks the protocol
// (sequence number, direction or MAC). The connection must be closed and the
// handshake repeated; bytes are never skipped silently.
type ProtocolError struct {
	Message string
}

func (e *ProtocolError) Error() string { return "protocol violation: " + e.Message }

// SendDT builds and writes one application DT and advances the transmit
// sequence number. Payloads larger than MaxDTDataLen are rejected; callers
// slice the application stream first.
func (s *Session) SendDT(payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("DT payload is empty")
	}
	if len(payload) > MaxDTDataLen {
		return fmt.Errorf("DT payload is %d bytes, max %d", len(payload), MaxDTDataLen)
	}
	tag, err := mac.MAC(s.KS, s.SAF, mac.InputDT(s.RemoteID, sapduDTClient, payload))
	if err != nil {
		return err
	}
	sapdu := make([]byte, 0, 1+len(payload)+len(tag))
	sapdu = append(sapdu, sapduDTClient)
	sapdu = append(sapdu, payload...)
	sapdu = append(sapdu, tag...)

	pkt := &codec.ALEPKT{
		Version: s.Header.Version,
		AppType: s.Header.AppType,
		NR:      s.Header.NR,
		Type:    codec.ALETypeDT,
		SAPDU:   sapdu,
	}
	if err := s.writePacket(pkt, true); err != nil {
		return fmt.Errorf("send DT: %w", err)
	}
	return nil
}

// AcceptDT validates a received DT (SAPDU type, direction, ALE sequence
// number, MAC) and returns its application payload. Any failure is a
// ProtocolError; the caller closes the connection and re-handshakes.
func (s *Session) AcceptDT(pkt *codec.ALEPKT) ([]byte, error) {
	if pkt.Type != codec.ALETypeDT {
		return nil, &ProtocolError{fmt.Sprintf("expected a DT, got ALE type %s", pkt.TypeName())}
	}
	sp, err := codec.ParseSAPDU(pkt.SAPDU, mac.MacSize(s.SAF))
	if err != nil {
		return nil, &ProtocolError{fmt.Sprintf("unparsable SAPDU: %v", err)}
	}
	if sp.Type != codec.SAPDUTypeDT {
		return nil, &ProtocolError{fmt.Sprintf("expected a DT SAPDU, got %s", sp.Name())}
	}
	if sp.Direction != 1 {
		return nil, &ProtocolError{fmt.Sprintf("DT direction %d is not server → client", sp.Direction)}
	}
	if pkt.SN != s.rxSN+1 {
		return nil, &ProtocolError{fmt.Sprintf("DT SN %d does not follow %d", pkt.SN, s.rxSN)}
	}
	if !mac.Verify(s.KS, s.SAF, mac.InputDT(s.LocalID, sp.Raw[0], sp.Payload), sp.MAC) {
		return nil, &ProtocolError{fmt.Sprintf("DT SN %d has a bad MAC", pkt.SN)}
	}
	s.rxSN = pkt.SN
	return sp.Payload, nil
}

// Disconnect sends a DI with the given reason and sub-reason. It does not
// close the socket; the caller does that after the DI is written. The
// sequence number is not advanced because the connection ends here.
func (s *Session) Disconnect(reason, subReason uint8) error {
	closeMode := uint8(0xAA) // the reference stack's default close-socket command
	pkt := &codec.ALEPKT{
		Version: s.Header.Version,
		AppType: s.Header.AppType,
		NR:      s.Header.NR,
		Type:    codec.ALETypeDI,
		SAPDU:   []byte{byte(codec.SAPDUTypeDI) << 1, reason, subReason, closeMode},
	}
	if err := s.writePacket(pkt, false); err != nil {
		return fmt.Errorf("send DI: %w", err)
	}
	return nil
}
