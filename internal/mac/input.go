package mac

import "encoding/binary"

// MASL MAC input encodings for the handshake messages and application data.
// Each input starts with a two-byte length field, then the destination
// address (DA, 3 bytes) and the SAPDU type byte; the handshake messages with
// nonces carry RA and RB with a message-specific order.
//
// Ported from GM_RSSP2_SFM_MASL_Implement.c:
//   Send_AU2 / Data_Indication_AU2 (Text3, 29 bytes)
//   Send_AU3 / Data_Indication_AU3 (Text5, 22 bytes)
//   SendAR  / Data_Indication_AR  (TextAR, 6 bytes)
//   Send DT / Data_Indication_Common_Data (length + DA + type + payload)
//
// The CTCS-ID type occupies the top three bits of the SAPDU byte. AU1 and AU2
// carry the sender's type there; AU3, AR, DT and DI always use type 0, matching
// the reference stack (Text5[5] = 0x06, TextAR[5] = 0x13).

func putID(b []byte, id uint32) {
	b[0] = byte(id >> 16)
	b[1] = byte(id >> 8)
	b[2] = byte(id)
}

// InputAU2 is the MAC input for AU2 as the client verifies it: the client
// local ID is DA, the server ID is SA, and the nonces appear as RA then RB.
// remoteType is the client's configured CTCS-ID type for the server; the
// reference stack uses it in the SAPDU byte instead of the received byte.
func InputAU2(localID, remoteID uint32, remoteType uint8, saf int, ra, rb []byte) []byte {
	b := make([]byte, 29)
	b[1] = 27
	putID(b[2:], localID)       // DA
	b[5] = remoteType<<5 | 0x05 // ETY|MTI|DF, CTCS-ID type
	putID(b[6:], remoteID)      // SA
	b[9] = byte(saf)
	copy(b[10:18], ra)
	copy(b[18:26], rb)
	putID(b[26:], localID) // DA again
	return b
}

// InputAU3 is the MAC input for AU3 as the client sends it: the server ID is
// DA, followed by RB then RA.
func InputAU3(remoteID uint32, rb, ra []byte) []byte {
	b := make([]byte, 22)
	b[1] = 20
	putID(b[2:], remoteID) // DA
	b[5] = 0x06            // ETY|MTI|DF
	copy(b[6:14], rb)
	copy(b[14:22], ra)
	return b
}

// InputAR is the MAC input for AR as the client verifies it: the client
// local ID is DA and the message type byte is 0x13.
func InputAR(localID uint32) []byte {
	b := make([]byte, 6)
	b[1] = 4
	putID(b[2:], localID) // DA
	b[5] = 0x13           // ETY|MTI|DF
	return b
}

// InputDT is the MAC input for an application DT. destID is the receiver of
// the packet and sapduFirst is the SAPDU's first byte as it appears on the
// wire (0x0a client → server, 0x0b server → client). The length field counts
// the payload plus the DA and type bytes.
func InputDT(destID uint32, sapduFirst byte, payload []byte) []byte {
	b := make([]byte, 6+len(payload))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(payload)+4))
	putID(b[2:], destID) // DA
	b[5] = sapduFirst
	copy(b[6:], payload)
	return b
}
