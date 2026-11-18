// Package codec implements the RSSP-2 native ALE/CFM wire format:
// ALEPKT parsing and building, SAPDU parsing, CRC16 and stream framing.
//
// Every constant and layout here is ported from ref_code:
//   - ALE common header: 10 bytes (length, version, app type, SN, N/R, type, CRC)
//     GM_RSSP2_CFM_API.c GM_RSSP2_ALE_Send_*_PKT, GM_RSSP2_ALE_Extract_Legal_PKT_From_TCP
//   - AU1 header: caller/callee CTCS-IDs (4+4) and service class (1) after the
//     common header; AU1 SAPDU is 13 bytes (GM_RSSP2_SFM_MASL_Implement.c
//     GM_RSSP2_MASL_Impt_Send_AU1).
//   - AU2 header adds the local CTCS-ID (4 bytes); SAPDU is
//     ETY|MTI|DF, SA(3), SaF(1), RA(8), MAC(8 or 16). AU1's SAPDU is the same
//     shape with RB(8) (client nonce) and no MAC.
//   - CRC16: poly 0x1021, init 0xFFFF, MSB-first over header bytes 0-7,
//     stored big-endian at bytes 8-9 (GM_RSSP2_CRC.c).
package codec

// ALE header constants.
const (
	ALEHeaderLen = 10
	// LengthFieldBias is added to the two-byte length field to get the
	// total packet length (ref_code: alepkt_len + 2).
	LengthFieldBias = 2

	ALETypeAU1   = 1
	ALETypeAU2   = 2
	ALETypeDT    = 3
	ALETypeDI    = 4
	ALETypeDT5   = 5
	ALETypeMax   = 5
	AU1TotalLen  = 32
	AU1HeaderLen = 19 // common header + caller + callee + service class
	AU2HeaderLen = 14 // common header + local CTCS-ID
	DIMinLen     = ALEHeaderLen + 3
)

// SAPDU type values (ETY|MTI|DF byte >> 1, masked with 0x0F).
const (
	SAPDUTypeAU1 = 1
	SAPDUTypeAU2 = 2
	SAPDUTypeAU3 = 3
	SAPDUTypeDT  = 5
	SAPDUTypeDI  = 8
	SAPDUTypeAR  = 9
)

// Safety algorithm values (SaF byte).
const (
	SaF3DES = 1
	SaFSM4  = 2
)

// MacLen returns the MAC length in bytes for a SaF value, or 0 if unknown.
func MacLen(saf int) int {
	switch saf {
	case SaF3DES:
		return 8
	case SaFSM4:
		return 16
	}
	return 0
}

// CRC16 computes the ALE header checksum.
func CRC16(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}
