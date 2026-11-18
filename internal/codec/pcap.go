package codec

import (
	"encoding/binary"
	"fmt"
)

// PayloadsFromCapture returns the TCP payloads of a libpcap or pcapng file,
// in file order. No TCP reassembly is performed: captures written by the test
// relay carry one segment per chunk in order, which is enough for framing.
func PayloadsFromCapture(data []byte) (payloads [][]byte, kind string, err error) {
	if len(data) < 4 {
		return nil, "", fmt.Errorf("capture too short")
	}
	if binary.LittleEndian.Uint32(data[0:4]) == 0x0A0D0D0A {
		p, err := payloadsFromPCAPNG(data)
		return p, "pcapng", err
	}
	switch {
	case data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1,
		data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4,
		data[0] == 0x4d && data[1] == 0x3c && data[2] == 0xb2 && data[3] == 0xa1,
		data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0x3c && data[3] == 0x4d:
		p, err := payloadsFromPCAP(data)
		return p, "pcap", err
	}
	return nil, "", fmt.Errorf("not a pcap or pcapng file")
}

func payloadsFromPCAP(data []byte) ([][]byte, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("truncated pcap header")
	}
	var order binary.ByteOrder
	switch {
	case data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1:
		order = binary.LittleEndian
	case data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4:
		order = binary.BigEndian
	case data[0] == 0x4d && data[1] == 0x3c && data[2] == 0xb2 && data[3] == 0xa1:
		order = binary.LittleEndian
	case data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0x3c && data[3] == 0x4d:
		order = binary.BigEndian
	default:
		return nil, fmt.Errorf("unknown pcap magic")
	}
	linkType := order.Uint32(data[20:24])
	var out [][]byte
	off := 24
	for off+16 <= len(data) {
		incl := int(order.Uint32(data[off+8 : off+12]))
		off += 16
		if incl < 0 || off+incl > len(data) {
			return out, fmt.Errorf("truncated pcap record")
		}
		if p := tcpPayload(data[off:off+incl], linkType); p != nil {
			out = append(out, p)
		}
		off += incl
	}
	return out, nil
}

func payloadsFromPCAPNG(data []byte) ([][]byte, error) {
	var order binary.ByteOrder
	var linkTypes []uint32
	var out [][]byte
	off := 0
	for off+12 <= len(data) {
		blockType := binary.LittleEndian.Uint32(data[off : off+4])
		if blockType == 0x0A0D0D0A { // section header: establishes byte order
			if off+12 > len(data) {
				break
			}
			bom := binary.LittleEndian.Uint32(data[off+8 : off+12])
			if bom == 0x1A2B3C4D {
				order = binary.LittleEndian
			} else {
				order = binary.BigEndian
			}
			linkTypes = nil
			total := int(order.Uint32(data[off+4 : off+8]))
			if total < 12 || off+total > len(data) {
				return out, fmt.Errorf("bad section header length")
			}
			off += total
			continue
		}
		if order == nil {
			return nil, fmt.Errorf("pcapng block before section header")
		}
		total := int(order.Uint32(data[off+4 : off+8]))
		if total < 12 || off+total > len(data) {
			return out, fmt.Errorf("truncated pcapng block")
		}
		body := data[off+8 : off+total-4]
		switch order.Uint32(data[off : off+4]) {
		case 1: // interface description
			if len(body) >= 2 {
				linkTypes = append(linkTypes, uint32(order.Uint16(body[0:2])))
			}
		case 6: // enhanced packet
			if len(body) >= 20 {
				ifID := int(order.Uint32(body[0:4]))
				caplen := int(order.Uint32(body[12:16]))
				if 20+caplen <= len(body) {
					lt := uint32(1)
					if ifID < len(linkTypes) {
						lt = linkTypes[ifID]
					}
					if p := tcpPayload(body[20:20+caplen], lt); p != nil {
						out = append(out, p)
					}
				}
			}
		case 3: // simple packet
			if len(body) >= 4 {
				origLen := int(order.Uint32(body[0:4]))
				avail := len(body) - 4
				if origLen < avail {
					avail = origLen
				}
				if p := tcpPayload(body[4:4+avail], 1); p != nil {
					out = append(out, p)
				}
			}
		}
		off += total
	}
	return out, nil
}

// tcpPayload extracts the TCP payload from one captured frame.
func tcpPayload(frame []byte, linkType uint32) []byte {
	var ip []byte
	switch linkType {
	case 101, 12, 228: // raw IP (v4/v6 handled by version nibble)
		ip = frame
	case 1: // Ethernet
		if len(frame) < 14 {
			return nil
		}
		et := binary.BigEndian.Uint16(frame[12:14])
		off := 14
		for et == 0x8100 || et == 0x88a8 {
			if len(frame) < off+4 {
				return nil
			}
			et = binary.BigEndian.Uint16(frame[off+2 : off+4])
			off += 4
		}
		if et != 0x0800 {
			return nil
		}
		ip = frame[off:]
	case 113: // Linux cooked v1
		if len(frame) < 16 {
			return nil
		}
		if binary.BigEndian.Uint16(frame[14:16]) != 0x0800 {
			return nil
		}
		ip = frame[16:]
	case 276: // Linux cooked v2
		if len(frame) < 20 {
			return nil
		}
		if binary.BigEndian.Uint16(frame[0:2]) != 0x0800 {
			return nil
		}
		ip = frame[20:]
	default:
		return nil
	}
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return nil
	}
	ihl := int(ip[0]&0x0F) * 4
	if ihl < 20 || len(ip) < ihl {
		return nil
	}
	if ip[9] != 6 {
		return nil
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total < ihl || total > len(ip) {
		total = len(ip)
	}
	if binary.BigEndian.Uint16(ip[6:8])&0x1FFF != 0 {
		return nil // fragment
	}
	tcp := ip[ihl:total]
	if len(tcp) < 20 {
		return nil
	}
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || doff > len(tcp) {
		return nil
	}
	if len(tcp) == doff {
		return nil
	}
	return append([]byte(nil), tcp[doff:]...)
}
